package abuse

import (
	"log/slog"
	"time"

	"boomgate-http/internal/config"
	"boomgate-http/internal/ipcache"
	"boomgate-http/internal/telemetry"
)

type Reporter struct {
	rdap       *RDAPClient
	dedupCache *ipcache.Cache[bool]
	mailer     *Mailer
	cfg        *config.Config
}

func NewReporter(cfg *config.Config) *Reporter {
	return &Reporter{
		rdap:       NewRDAPClient(cfg.RDAPCacheTTL),
		dedupCache: ipcache.New[bool](cfg.AbuseDedupTTL),
		mailer:     NewMailer(),
		cfg:        cfg,
	}
}

// Enrich performs RDAP lookup and populates the event's abuse fields.
// Returns the RDAP result (may be nil).
func (r *Reporter) Enrich(event *telemetry.HitEvent) *RDAPResult {
	// Whitelist: never look up or report internal / private / reserved source
	// IPs. These come from our own infrastructure and security testing;
	// reporting them just spams IANA (which owns the reserved ranges).
	if isInternalIP(event.SourceIP) {
		slog.Debug("skipping internal/reserved source ip", "ip", event.SourceIP)
		return nil
	}

	rdap, err := r.rdap.Lookup(event.SourceIP)
	if err != nil {
		slog.Debug("rdap lookup failed", "ip", event.SourceIP, "error", err)
		return nil
	}
	event.AbuseEmail = rdap.AbuseEmail
	return rdap
}

// Report sends an X-ARF abuse report if the IP hasn't been reported recently.
func (r *Reporter) Report(event *telemetry.HitEvent, rdap *RDAPResult) {
	if !r.cfg.AbuseEnabled {
		return
	}

	if rdap == nil || rdap.AbuseEmail == "" {
		return
	}

	// Hold (do not auto-send) any report whose abuse contact resolves to IANA.
	// Reserved/special-purpose space is registered to IANA; these must be
	// reviewed by a human, never auto-mailed to abuse@iana.org. Mark the IP as
	// handled so it is not retried on every subsequent hit.
	if isIANAEmail(rdap.AbuseEmail) {
		r.dedupCache.Set(event.SourceIP, true)
		slog.Warn("abuse report held: contact resolves to IANA",
			"ip", event.SourceIP,
			"type", event.Type,
			"to", rdap.AbuseEmail,
		)
		return
	}

	if _, already := r.dedupCache.Get(event.SourceIP); already {
		slog.Debug("abuse report skipped (dedup)", "ip", event.SourceIP)
		return
	}

	msg := BuildXARFEmail(event, rdap, r.cfg.AbuseFrom, r.cfg.AbuseOrgEmail)
	if err := r.mailer.Send(msg); err != nil {
		slog.Error("abuse report failed", "ip", event.SourceIP, "error", err)
		return
	}

	r.dedupCache.Set(event.SourceIP, true)
	event.AbuseReported = true
	slog.Info("abuse report sent",
		"ip", event.SourceIP,
		"type", event.Type,
		"to", rdap.AbuseEmail,
		"timestamp", time.Now().UTC().Format(time.RFC3339),
	)
}
