package sshserver

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	mrand "math/rand"
	"net"
	"strings"
	"time"

	"boomgate-ssh/internal/logger"
	"boomgate-ssh/internal/shell"
	"golang.org/x/crypto/ssh"
)

// streamGarbage writes random hex to the channel in chunks with small
// delays between them, simulating corrupted output. Continues until the
// write fails (attacker disconnected). Returns total bytes written.
func streamGarbage(channel ssh.Channel) int64 {
	var total int64
	chunk := make([]byte, 64)
	for {
		rand.Read(chunk)
		line := hex.EncodeToString(chunk) + "\r\n"
		_, err := channel.Write([]byte(line))
		if err != nil {
			return total
		}
		total += int64(len(line))
		delay := 100 + mrand.Intn(400) // 100-500ms between chunks
		time.Sleep(time.Duration(delay) * time.Millisecond)
	}
}

const idleTimeout = 10 * time.Minute

func handleConnection(tcpConn net.Conn, sshCfg *ssh.ServerConfig, cfg Config) {
	defer tcpConn.Close()

	sshConn, channels, reqs, err := ssh.NewServerConn(tcpConn, sshCfg)
	if err != nil {
		return // failed handshake, scanner probing
	}
	defer sshConn.Close()

	session := &logger.Session{
		RemoteAddr:    tcpConn.RemoteAddr().String(),
		Username:      sshConn.Permissions.Extensions["user"],
		Password:      sshConn.Permissions.Extensions["pass"],
		ClientVersion: string(sshConn.ClientVersion()),
		StartTime:     time.Now(),
	}

	log.Printf("SSH login from %s user=%s pass=%s client=%s",
		session.RemoteAddr, session.Username, session.Password, session.ClientVersion)

	defer func() {
		session.Duration = time.Since(session.StartTime)
		logger.WriteSessionLog(cfg.LogDir, session)
		log.Printf("SSH session ended from %s: duration=%s commands=%d bytes=%d",
			session.RemoteAddr, session.Duration, session.CmdCount, session.BytesOut)
	}()

	go ssh.DiscardRequests(reqs)

	for newChannel := range channels {
		if newChannel.ChannelType() != "session" {
			newChannel.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}

		channel, requests, err := newChannel.Accept()
		if err != nil {
			continue
		}

		go handleRequests(requests)
		interactiveLoop(channel, session, cfg) // blocks until session ends
		return // one channel per connection
	}
}

func handleRequests(reqs <-chan *ssh.Request) {
	for req := range reqs {
		switch req.Type {
		case "pty-req", "window-change":
			if req.WantReply {
				req.Reply(true, nil)
			}
		case "shell":
			if req.WantReply {
				req.Reply(true, nil)
			}
		case "exec":
			if req.WantReply {
				req.Reply(true, nil)
			}
		default:
			if req.WantReply {
				req.Reply(false, nil)
			}
		}
	}
}

func interactiveLoop(channel ssh.Channel, session *logger.Session, cfg Config) {
	defer channel.Close()

	sh := shell.New(cfg.RootFS, session.Username)

	// Banner
	banner := fmt.Sprintf("Welcome to Alpine Linux 3.20\r\n%s@alpine:~$ ", session.Username)
	channel.Write([]byte(banner))

	buf := make([]byte, 1)
	var lineBuf []byte
	deadline := time.Now().Add(idleTimeout)

	for {
		// Check idle timeout
		if time.Now().After(deadline) {
			channel.Write([]byte("\r\nConnection timed out.\r\n"))
			return
		}

		n, err := channel.Read(buf)
		if err != nil || n == 0 {
			return
		}
		deadline = time.Now().Add(idleTimeout)

		ch := buf[0]

		switch {
		case ch == '\r' || ch == '\n':
			// Echo newline
			channel.Write([]byte("\r\n"))

			line := strings.TrimSpace(string(lineBuf))
			lineBuf = lineBuf[:0]

			if line == "" {
				prompt := fmt.Sprintf("%s@alpine:%s$ ", session.Username, sh.CwdDisplay())
				channel.Write([]byte(prompt))
				continue
			}

			if line == "exit" || line == "quit" || line == "logout" {
				channel.Write([]byte("logout\r\n"))
				return
			}

			session.CmdCount++
			session.Commands = append(session.Commands, line)

			output := sh.Execute(line)

			if output == shell.ChaosGarbage {
				// Stream infinite garbage until the attacker disconnects
				session.BytesOut += streamGarbage(channel)
			} else {
				// Convert \n to \r\n for terminal
				output = strings.ReplaceAll(output, "\n", "\r\n")
				channel.Write([]byte(output))
				session.BytesOut += int64(len(output))
			}

			prompt := fmt.Sprintf("%s@alpine:%s$ ", session.Username, sh.CwdDisplay())
			channel.Write([]byte(prompt))

		case ch == 127 || ch == 8: // backspace / delete
			if len(lineBuf) > 0 {
				lineBuf = lineBuf[:len(lineBuf)-1]
				channel.Write([]byte("\b \b")) // erase character on terminal
			}

		case ch == 3: // Ctrl-C
			channel.Write([]byte("^C\r\n"))
			lineBuf = lineBuf[:0]
			prompt := fmt.Sprintf("%s@alpine:%s$ ", session.Username, sh.CwdDisplay())
			channel.Write([]byte(prompt))

		case ch == 4: // Ctrl-D
			if len(lineBuf) == 0 {
				channel.Write([]byte("logout\r\n"))
				return
			}

		case ch == 27: // escape sequence (arrow keys etc)
			// Read and discard the rest of the escape sequence
			esc := make([]byte, 2)
			channel.Read(esc)
			// Ignore arrow keys, etc.

		case ch >= 32 && ch < 127: // printable ASCII
			lineBuf = append(lineBuf, ch)
			time.Sleep(sh.EchoDelay())
			channel.Write([]byte{ch}) // echo

		default:
			// Ignore other control characters
		}
	}
}
