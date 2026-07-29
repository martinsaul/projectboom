package sshlog

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"boomgate-http/internal/telemetry"
)

type Tailer struct {
	path      string
	eventChan chan<- *telemetry.HitEvent
}

func NewTailer(path string, eventChan chan<- *telemetry.HitEvent) *Tailer {
	return &Tailer{path: path, eventChan: eventChan}
}

func (t *Tailer) Run(ctx context.Context) {
	slog.Info("ssh log tailer starting", "path", t.path)

	for {
		if err := t.tailFile(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.Warn("ssh log tail error, retrying", "error", err)
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (t *Tailer) tailFile(ctx context.Context) error {
	f, err := os.Open(t.path)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer f.Close()

	// Seek to end -- we only want new lines
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return fmt.Errorf("seek: %w", err)
	}

	var lastInode uint64
	if info, err := f.Stat(); err == nil {
		lastInode = fileInode(info)
	}

	scanner := bufio.NewScanner(f)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if scanner.Scan() {
			line := scanner.Text()
			if event := parseLine(line); event != nil {
				select {
				case t.eventChan <- event:
				default:
					slog.Warn("event channel full, dropping SSH event")
				}
			}
			continue
		}

		// No more data -- check for file rotation
		if info, err := os.Stat(t.path); err == nil {
			newInode := fileInode(info)
			if newInode != lastInode {
				slog.Info("ssh log file rotated, reopening")
				return nil // outer loop will reopen
			}
		}

		// Poll for new data
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// parseLine parses the pipe-delimited SSH log format:
// IP|ssh|user:pass|LOGIN|bytes|duration_s|cmd_count|client_version|commands
func parseLine(line string) *telemetry.HitEvent {
	parts := strings.SplitN(line, "|", 9)
	if len(parts) < 8 {
		return nil
	}

	if parts[1] != "ssh" {
		return nil
	}

	bytesOut, _ := strconv.ParseInt(parts[4], 10, 64)
	durationSec, _ := strconv.ParseFloat(parts[5], 64)
	cmdCount, _ := strconv.Atoi(parts[6])

	durationMs := int64(durationSec * 1000)
	now := time.Now().UTC()

	var commands string
	if len(parts) >= 9 {
		commands = parts[8]
	}

	return &telemetry.HitEvent{
		Version:        2,
		Type:           "ssh",
		Timestamp:      now,
		SourceIP:       parts[0],
		Host:           "ssh",
		Path:           "SSH Login",
		Method:         "LOGIN",
		UserAgent:      parts[7],
		Strategy:       "ssh_honeypot",
		StrategyDetail: "",
		BytesSent:      bytesOut,
		Completed:      true,
		StartTime:      now.Add(-time.Duration(durationMs) * time.Millisecond),
		EndTime:        now,
		DurationMs:     durationMs,
		Credentials:    parts[2],
		CmdCount:       cmdCount,
		Commands:       commands,
	}
}
