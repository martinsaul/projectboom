package abuse

import (
	"bytes"
	"fmt"
	"log/slog"
	"os/exec"
)

type Mailer struct{}

func NewMailer() *Mailer {
	return &Mailer{}
}

func (m *Mailer) Send(message []byte) error {
	cmd := exec.Command("msmtp", "-a", "default", "-t")
	cmd.Stdin = bytes.NewReader(message)

	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		slog.Error("msmtp failed", "error", err, "stderr", stderr.String())
		return fmt.Errorf("msmtp: %w: %s", err, stderr.String())
	}

	return nil
}
