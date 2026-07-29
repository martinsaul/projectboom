package sshserver

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"
)

type Config struct {
	ListenAddr    string
	HostKeyPath   string
	RootFS        string
	LogDir        string
	ServerVersion string
	MaxConns      int
}

func ListenAndServe(cfg Config) error {
	hostKey, err := loadOrGenerateHostKey(cfg.HostKeyPath)
	if err != nil {
		return fmt.Errorf("host key: %w", err)
	}

	sshCfg := &ssh.ServerConfig{
		PasswordCallback: func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			return &ssh.Permissions{
				Extensions: map[string]string{
					"user": conn.User(),
					"pass": string(password),
				},
			}, nil
		},
		ServerVersion: cfg.ServerVersion,
	}
	sshCfg.AddHostKey(hostKey)

	listener, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	log.Printf("SSH honeypot listening on %s", cfg.ListenAddr)

	var activeConns atomic.Int32
	var wg sync.WaitGroup

	for {
		tcpConn, err := listener.Accept()
		if err != nil {
			log.Printf("accept error: %v", err)
			continue
		}

		if int(activeConns.Load()) >= cfg.MaxConns {
			log.Printf("max connections reached (%d), rejecting %s", cfg.MaxConns, tcpConn.RemoteAddr())
			tcpConn.Close()
			continue
		}

		activeConns.Add(1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer activeConns.Add(-1)
			handleConnection(tcpConn, sshCfg, cfg)
		}()
	}
}

func loadOrGenerateHostKey(path string) (ssh.Signer, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		return ssh.ParsePrivateKey(data)
	}

	log.Printf("Generating new ED25519 host key at %s", path)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	pemBlock, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, err
	}

	pemData := pem.EncodeToMemory(pemBlock)
	if err := os.WriteFile(path, pemData, 0600); err != nil {
		return nil, fmt.Errorf("write host key: %w", err)
	}

	return ssh.ParsePrivateKey(pemData)
}
