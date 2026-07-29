package server

import (
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"boomgate-http/internal/strategy"
	"boomgate-http/internal/telemetry"
)

type Server struct {
	strategy  strategy.Strategy
	eventChan chan<- *telemetry.HitEvent
}

func New(strat strategy.Strategy, eventChan chan<- *telemetry.HitEvent) *Server {
	return &Server{
		strategy:  strat,
		eventChan: eventChan,
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	startTime := time.Now()
	clientIP := extractClientIP(r)
	headers := captureHeaders(r)

	bytesWritten, completed, detail := s.strategy.Execute(w, r)

	endTime := time.Now()

	event := &telemetry.HitEvent{
		Version:        2,
		Type:           "http",
		Timestamp:      startTime.UTC(),
		SourceIP:       clientIP,
		Host:           r.Host,
		Path:           r.RequestURI,
		Method:         r.Method,
		UserAgent:      r.UserAgent(),
		Headers:        headers,
		Strategy:       s.strategy.Name(),
		StrategyDetail: detail,
		BytesSent:      bytesWritten,
		Completed:      completed,
		StartTime:      startTime.UTC(),
		EndTime:        endTime.UTC(),
		DurationMs:     endTime.Sub(startTime).Milliseconds(),
	}

	slog.Info("hit",
		"ip", clientIP,
		"host", r.Host,
		"path", r.RequestURI,
		"method", r.Method,
		"bytes", bytesWritten,
		"completed", completed,
		"duration_ms", event.DurationMs,
		"ua", r.UserAgent(),
	)

	select {
	case s.eventChan <- event:
	default:
		slog.Warn("event channel full, dropping event", "ip", clientIP)
	}
}

// captureHeaders grabs all request headers, flattening multi-value headers
// with commas. Skips headers that are already captured as dedicated fields
// or are Traefik/proxy internals.
func captureHeaders(r *http.Request) map[string]string {
	skip := map[string]bool{
		"User-Agent":       true,
		"Host":             true,
		"Cf-Connecting-Ip": true,
		"X-Forwarded-For":  true,
		"X-Real-Ip":        true,
	}

	headers := make(map[string]string, len(r.Header))
	for name, values := range r.Header {
		if skip[http.CanonicalHeaderKey(name)] {
			continue
		}
		headers[name] = strings.Join(values, ", ")
	}
	return headers
}

func extractClientIP(r *http.Request) string {
	if ip := r.Header.Get("CF-Connecting-IP"); ip != "" {
		return strings.TrimSpace(ip)
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	if ip := r.Header.Get("X-Real-Ip"); ip != "" {
		return strings.TrimSpace(ip)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
