package main

import (
	"crypto/sha256"
	"fmt"
	"log"
	"os"
	"time"

	"boomgate-ssh/internal/sshserver"
)

const killswitchPath = "/root/.wallet/seed_phrase.txt"
const killswitchInterval = 30 * time.Second

func main() {
	listenAddr := envOr("SSH_LISTEN_ADDR", ":2222")
	hostKeyPath := envOr("SSH_HOST_KEY_PATH", "/data/host_key")
	logDir := envOr("SSH_LOG_DIR", "/var/log/boomgate")
	serverVersion := envOr("SSH_SERVER_VERSION", "SSH-2.0-OpenSSH_9.6")
	maxConns := 50

	os.MkdirAll(logDir, 0755)
	os.MkdirAll("/data", 0755)

	// Initialize killswitch
	initialHash, err := hashFile(killswitchPath)
	if err != nil {
		log.Printf("WARNING: killswitch file not found at %s: %v", killswitchPath, err)
		log.Printf("Killswitch disabled -- proceeding without it")
	} else {
		log.Printf("Killswitch armed (hash=%s)", initialHash[:16])
		go killswitchMonitor(initialHash)
	}

	cfg := sshserver.Config{
		ListenAddr:    listenAddr,
		HostKeyPath:   hostKeyPath,
		RootFS:        "/",
		LogDir:        logDir,
		ServerVersion: serverVersion,
		MaxConns:      maxConns,
	}

	log.Printf("boomgate-ssh starting: listen=%s hostkey=%s logdir=%s version=%s maxconns=%d",
		listenAddr, hostKeyPath, logDir, serverVersion, maxConns)

	if err := sshserver.ListenAndServe(cfg); err != nil {
		log.Fatalf("Fatal: %v", err)
	}
}

func killswitchMonitor(initialHash string) {
	for {
		time.Sleep(killswitchInterval)

		currentHash, err := hashFile(killswitchPath)
		if err != nil {
			log.Printf("KILLSWITCH TRIGGERED: file disappeared (%v) -- shutting down", err)
			os.Exit(1)
		}
		if currentHash != initialHash {
			log.Printf("KILLSWITCH TRIGGERED: hash changed (was=%s now=%s) -- shutting down",
				initialHash[:16], currentHash[:16])
			os.Exit(1)
		}
	}
}

func hashFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(data)
	return fmt.Sprintf("%x", h), nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
