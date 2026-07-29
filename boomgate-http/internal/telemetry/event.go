package telemetry

import "time"

type HitEvent struct {
	Version        int               `json:"version"`
	Type           string            `json:"type"`
	Timestamp      time.Time         `json:"timestamp"`
	SourceIP       string            `json:"source_ip"`
	Host           string            `json:"host"`
	Path           string            `json:"path"`
	Method         string            `json:"method"`
	UserAgent      string            `json:"user_agent"`
	Headers        map[string]string `json:"headers,omitempty"`
	Strategy       string            `json:"strategy"`
	StrategyDetail string            `json:"strategy_detail"`
	BytesSent      int64             `json:"bytes_sent"`
	Completed      bool              `json:"completed"`
	StartTime      time.Time         `json:"start_time"`
	EndTime        time.Time         `json:"end_time"`
	DurationMs     int64             `json:"duration_ms"`
	AbuseEmail     string            `json:"abuse_email,omitempty"`
	AbuseReported  bool              `json:"abuse_reported"`

	// SSH-specific fields
	Credentials string `json:"credentials,omitempty"`
	CmdCount    int    `json:"cmd_count,omitempty"`
	Commands    string `json:"commands,omitempty"`
}
