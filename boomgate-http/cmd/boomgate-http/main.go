package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"boomgate-http/internal/abuse"
	"boomgate-http/internal/config"
	"boomgate-http/internal/mqtt"
	"boomgate-http/internal/server"
	"boomgate-http/internal/sshlog"
	"boomgate-http/internal/strategy"
	"boomgate-http/internal/telemetry"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	cfg := config.Load()

	// Load gzip bomb strategy
	bombStrategy, err := strategy.NewGzipBomb(cfg.BombDir)
	if err != nil {
		slog.Error("failed to load gzip bombs", "dir", cfg.BombDir, "error", err)
		os.Exit(1)
	}

	// Connect to MQTT (async, retries in background)
	publisher := mqtt.NewPublisher(cfg.MQTTBroker, cfg.MQTTClientID, cfg.MQTTUser, cfg.MQTTPass, cfg.MQTTTopic)
	defer publisher.Close()

	// Abuse reporter
	reporter := abuse.NewReporter(cfg)

	// Event processing pipeline
	eventChan := make(chan *telemetry.HitEvent, 256)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()

	// Event processor goroutine
	go func() {
		for event := range eventChan {
			rdap := reporter.Enrich(event)
			reporter.Report(event, rdap)
			if err := publisher.Publish(event); err != nil {
				slog.Warn("mqtt publish failed", "error", err)
			}
		}
	}()

	// Start SSH log tailer
	sshTailer := sshlog.NewTailer(cfg.SSHLogPath, eventChan)
	go sshTailer.Run(ctx)

	// HTTP server
	srv := &http.Server{
		Addr:         cfg.ListenAddr,
		Handler:      server.New(bombStrategy, eventChan),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 5 * time.Minute,
		IdleTimeout:  30 * time.Second,
	}

	go func() {
		slog.Info("boomgate-http starting", "addr", cfg.ListenAddr, "bombs", cfg.BombDir)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("http server error", "error", err)
			cancel()
		}
	}()

	<-ctx.Done()
	slog.Info("shutting down")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	srv.Shutdown(shutdownCtx)

	close(eventChan)
	slog.Info("boomgate-http stopped")
}
