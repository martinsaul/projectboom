package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ListenAddr string
	BombDir    string

	MQTTBroker   string
	MQTTTopic    string
	MQTTUser     string
	MQTTPass     string
	MQTTClientID string

	AbuseFrom     string
	AbuseOrgEmail string
	AbuseDedupTTL time.Duration
	AbuseEnabled  bool

	RDAPCacheTTL time.Duration

	SSHLogPath string

	// Cloudflare trusted ranges for real IP extraction
	TrustedCIDRs []string
}

func Load() *Config {
	return &Config{
		ListenAddr:      envOr("LISTEN_ADDR", ":80"),
		BombDir:         envOr("BOMB_DIR", "/bombs"),
		MQTTBroker:      envOr("MQTT_BROKER", "tcp://mqtt:1883"),
		MQTTTopic:       envOr("MQTT_TOPIC", "boomgate/hits"),
		MQTTUser:        envOr("MQTT_USER", ""),
		MQTTPass:        envOr("MQTT_PASS", ""),
		MQTTClientID:    envOr("MQTT_CLIENT_ID", "boomgate-http"),
		AbuseFrom:     envOr("ABUSE_FROM", "abuse@example.com"),
		AbuseOrgEmail: envOr("ABUSE_ORG_EMAIL", "admin@example.com"),
		AbuseDedupTTL: envDuration("ABUSE_DEDUP_TTL", 24*time.Hour),
		AbuseEnabled:  envBool("ABUSE_ENABLED", true),
		RDAPCacheTTL:  envDuration("RDAP_CACHE_TTL", 1*time.Hour),
		SSHLogPath:    envOr("SSH_LOG_PATH", "/var/log/boomgate/ssh.log"),
		TrustedCIDRs:  defaultTrustedCIDRs(),
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	if v := os.Getenv(key); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return fallback
}

func defaultTrustedCIDRs() []string {
	if v := os.Getenv("TRUSTED_CIDRS"); v != "" {
		return strings.Split(v, ",")
	}
	// Docker internal + Cloudflare IPv4 ranges
	return []string{
		"172.16.0.0/12", "192.168.0.0/16", "10.0.0.0/8",
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
		"103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
		"190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
		"198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	}
}
