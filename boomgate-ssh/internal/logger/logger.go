package logger

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Session struct {
	RemoteAddr    string
	Username      string
	Password      string
	ClientVersion string
	StartTime     time.Time
	Duration      time.Duration
	CmdCount      int
	BytesOut      int64
	Commands      []string
}

func WriteSessionLog(logDir string, s *Session) {
	// Extract IP without port
	ip := s.RemoteAddr
	if idx := strings.LastIndex(ip, ":"); idx != -1 {
		ip = ip[:idx]
	}

	// Sanitize fields (no pipes allowed in values)
	sanitize := func(s string) string { return strings.ReplaceAll(s, "|", "_") }
	user := sanitize(s.Username)
	pass := sanitize(s.Password)
	client := sanitize(s.ClientVersion)

	// Commands joined with semicolons, sanitized
	cmds := ""
	if len(s.Commands) > 0 {
		sanitized := make([]string, len(s.Commands))
		for i, c := range s.Commands {
			sanitized[i] = sanitize(c)
		}
		cmds = strings.Join(sanitized, "; ")
	}

	line := fmt.Sprintf("%s|ssh|%s:%s|LOGIN|%d|%.0f|%d|%s|%s\n",
		ip, user, pass, s.BytesOut, s.Duration.Seconds(), s.CmdCount, client, cmds)

	logPath := filepath.Join(logDir, "ssh.log")
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		log.Printf("Failed to write session log: %v", err)
		return
	}
	defer f.Close()

	f.WriteString(line)
}
