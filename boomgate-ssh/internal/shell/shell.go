package shell

import (
	"crypto/rand"
	"encoding/hex"
	"math/big"
	mrand "math/rand"
	"path/filepath"
	"strings"
	"time"
)

type Shell struct {
	RootFS   string
	Cwd      string // logical cwd (relative to rootfs)
	Username string
	CmdCount int
	Env      map[string]string
}

func New(rootFS, username string) *Shell {
	return &Shell{
		RootFS:   rootFS,
		Cwd:      "/root",
		Username: username,
		Env: map[string]string{
			"HOME":    "/root",
			"USER":    username,
			"SHELL":   "/bin/ash",
			"PATH":    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"TERM":    "xterm-256color",
			"LANG":    "C.UTF-8",
			"LOGNAME": username,
		},
	}
}

func (s *Shell) CwdDisplay() string {
	if s.Cwd == "/root" {
		return "~"
	}
	return s.Cwd
}

// ChaosGarbage is a sentinel value indicating the caller should stream
// infinite garbage to the channel instead of returning a fixed string.
const ChaosGarbage = "\x00CHAOS_GARBAGE"

func (s *Shell) Execute(cmdLine string) string {
	s.CmdCount++

	// Apply delay
	delay := s.calcDelay()
	time.Sleep(delay)

	// Check for redirects/pipes -- swallow silently
	if containsRedirect(cmdLine) {
		if s.shouldInjectGarbage() {
			return ChaosGarbage
		}
		return ""
	}

	// Parse command
	parts := parseCommandLine(cmdLine)
	if len(parts) == 0 {
		return ""
	}

	cmd := parts[0]
	args := parts[1:]

	// Chaos: 40% chance of infinite garbage instead of real output
	if s.shouldInjectGarbage() {
		return ChaosGarbage
	}

	// Dispatch
	if handler, ok := readOnlyCommands[cmd]; ok {
		return handler(s, args)
	}
	if handler, ok := cannedCommands[cmd]; ok {
		return handler(s, args)
	}
	if isDeniedCommand(cmd) {
		return cmd + ": Permission denied\n"
	}
	return "sh: " + cmd + ": not found\n"
}

// EchoDelay returns a random delay to apply before echoing a keystroke.
func (s *Shell) EchoDelay() time.Duration {
	base := 50 + mrand.Intn(150) // 50-200ms
	return time.Duration(base) * time.Millisecond
}

func (s *Shell) ResolvePath(path string) string {
	if !filepath.IsAbs(path) {
		path = filepath.Join(s.Cwd, path)
	}
	return filepath.Clean(path)
}

func (s *Shell) RealPath(logicalPath string) string {
	return filepath.Join(s.RootFS, logicalPath)
}

func (s *Shell) calcDelay() time.Duration {
	base := 2.0
	fuzzN, _ := rand.Int(rand.Reader, big.NewInt(1000))
	fuzz := float64(fuzzN.Int64()) / 1000.0
	delay := base*(1.0+float64(s.CmdCount)*0.3) + fuzz
	if delay > 30.0 {
		delay = 30.0
	}
	return time.Duration(delay * float64(time.Second))
}

func (s *Shell) shouldInjectGarbage() bool {
	return mrand.Float64() < 0.4
}

func generateGarbage() string {
	n := mrand.Intn(301) + 200 // 200-500 bytes
	buf := make([]byte, n)
	rand.Read(buf)
	return hex.EncodeToString(buf)
}

func containsRedirect(cmdLine string) bool {
	return strings.Contains(cmdLine, ">>") ||
		strings.Contains(cmdLine, ">") ||
		strings.Contains(cmdLine, "|")
}

func parseCommandLine(line string) []string {
	var parts []string
	var current strings.Builder
	inQuote := byte(0)

	for i := 0; i < len(line); i++ {
		ch := line[i]
		switch {
		case inQuote != 0:
			if ch == inQuote {
				inQuote = 0
			} else {
				current.WriteByte(ch)
			}
		case ch == '"' || ch == '\'':
			inQuote = ch
		case ch == ' ' || ch == '\t':
			if current.Len() > 0 {
				parts = append(parts, current.String())
				current.Reset()
			}
		default:
			current.WriteByte(ch)
		}
	}
	if current.Len() > 0 {
		parts = append(parts, current.String())
	}
	return parts
}
