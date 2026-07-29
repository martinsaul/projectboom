package abuse

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"boomgate-http/internal/telemetry"
)

func BuildXARFEmail(event *telemetry.HitEvent, rdap *RDAPResult, fromAddr, orgEmail string) []byte {
	boundary := fmt.Sprintf("xarf-%d", time.Now().UnixNano())
	ip := event.SourceIP
	ts := event.Timestamp.UTC().Format(time.RFC3339)
	humanTs := event.Timestamp.UTC().Format("2006-01-02T15:04:05 UTC")

	var subject, humanBody, samplePayload, reportDesc string
	var dstPort int

	if event.Type == "ssh" {
		subject = fmt.Sprintf("Abuse Report: Unauthorized SSH Credential Testing from %s", ip)
		reportDesc = "SSH honeypot: unauthorized credential testing and post-authentication activity"
		dstPort = 22
		samplePayload = fmt.Sprintf(
			"Unauthorized SSH credential testing from %s: credentials=%s, session=%dms, commands_executed=%d [%s]",
			ip, event.Credentials, event.DurationMs, event.CmdCount, event.Commands,
		)
		humanBody = fmt.Sprintf(
			"Our automated security systems detected unauthorized SSH credential\n"+
				"testing originating from %s against our infrastructure.\n\n"+
				"This host successfully authenticated to an SSH honeypot using guessed\n"+
				"credentials, confirming active credential stuffing or brute-force activity.\n\n"+
				"Timestamp: %s\n"+
				"Source IP: %s\n"+
				"Credentials Used: %s\n"+
				"Duration: %dms\n"+
				"Commands Executed: %d",
			ip, humanTs, ip, event.Credentials, event.DurationMs, event.CmdCount,
		)
		if event.Commands != "" {
			humanBody += fmt.Sprintf("\n\nCommands run during session:\n%s", event.Commands)
		}
	} else {
		subject = fmt.Sprintf("Abuse Report: Unauthorized Vulnerability Scanning from %s", ip)
		reportDesc = "Honeypot log: unauthorized vulnerability scanning"
		dstPort = 443
		samplePayload = fmt.Sprintf(
			"%s %s from %s via %s at %s (bytes=%d, completed=%v)",
			event.Method, event.Path, ip, event.UserAgent, ts, event.BytesSent, event.Completed,
		)
		humanBody = fmt.Sprintf(
			"Our automated security systems detected unauthorized vulnerability\n"+
				"scanning from %s targeting administrative paths on our infrastructure.\n\n"+
				"Timestamp: %s\n"+
				"Source IP: %s\n"+
				"Method: %s\n"+
				"User-Agent: %s\n"+
				"Bytes Downloaded: %s\n"+
				"Download Completed: %v\n"+
				"Target: https://%s%s\n\n"+
				"(NOTE: Please do not visit the target URL listed above. It is part\n"+
				"of an automated honeypot system and visiting it will trigger another\n"+
				"abuse report as well as collect metadata from your connection.)",
			ip, humanTs, ip, event.Method, event.UserAgent,
			humanBytes(event.BytesSent), event.Completed, event.Host, event.Path,
		)
	}

	// X-ARF v3 JSON payload
	xarfPayload := map[string]any{
		"Version": "3",
		"ReporterInfo": map[string]any{
			"ReporterType":      "Org",
			"ReporterOrg":       "Example Org",
			"ReporterOrgDomain": "example.com",
			"ReporterOrgEmail":  orgEmail,
		},
		"Disclosure": true,
		"Report": map[string]any{
			"ReportClass":     "Activity",
			"ReportType":      "LoginAttack",
			"ReportSubType":   "CredentialBruteForce",
			"Date":            ts,
			"SourceIp":        ip,
			"DestinationIp":   event.Host,
			"DestinationPort": dstPort,
			"Ongoing":         true,
			"Samples": []map[string]any{{
				"ContentType":   "text/plain",
				"Base64Encoded": false,
				"Description":   reportDesc,
				"Payload":       samplePayload,
			}},
		},
	}
	xarfJSON, _ := json.MarshalIndent(xarfPayload, "", "  ")
	xarfB64 := base64Encode(xarfJSON)

	// WHOIS report
	whoisReport := FormatWhoisReport(ip, rdap)
	whoisB64 := base64Encode([]byte(whoisReport))

	// Build MIME message
	var msg strings.Builder
	fmt.Fprintf(&msg, "To: %s\r\n", rdap.AbuseEmail)
	fmt.Fprintf(&msg, "From: %s\r\n", fromAddr)
	fmt.Fprintf(&msg, "Subject: %s\r\n", subject)
	msg.WriteString("MIME-Version: 1.0\r\n")
	msg.WriteString("X-XARF: PLAIN\r\n")
	msg.WriteString("Auto-Submitted: auto-generated\r\n")
	fmt.Fprintf(&msg, "Content-Type: multipart/report; report-type=feedback-report; boundary=\"%s\"\r\n", boundary)
	msg.WriteString("\r\n")

	// Part 1: Human-readable
	fmt.Fprintf(&msg, "--%s\r\n", boundary)
	msg.WriteString("Content-Type: text/plain; charset=utf-8\r\n\r\n")
	msg.WriteString("This is an X-ARF (eXtended Abuse Reporting Format) abuse report.\r\n\r\n")
	msg.WriteString(humanBody)
	fmt.Fprintf(&msg, "\r\n\r\nWHOIS/RDAP registration for this IP: https://rdap.org/ip/%s\r\n\r\n", ip)
	msg.WriteString("The machine-readable X-ARF report and full WHOIS registration\r\n")
	msg.WriteString("data are attached below.\r\n")
	msg.WriteString("Please investigate and take action per your AUP.\r\n\r\n")
	msg.WriteString("Regards,\r\n")
	msg.WriteString("Example Org Security Team (Human & AI Assisted)\r\n")
	fmt.Fprintf(&msg, "Contact: %s\r\n\r\n", fromAddr)

	// Part 2: feedback-report
	fmt.Fprintf(&msg, "--%s\r\n", boundary)
	msg.WriteString("Content-Type: message/feedback-report\r\n\r\n")
	msg.WriteString("Feedback-Type: xarf\r\n")
	msg.WriteString("User-Agent: AbuseReporter/3.0\r\n")
	msg.WriteString("Version: 3\r\n\r\n")

	// Part 3: X-ARF JSON
	fmt.Fprintf(&msg, "--%s\r\n", boundary)
	fmt.Fprintf(&msg, "Content-Type: application/json; name=\"report.json\"\r\n")
	msg.WriteString("Content-Disposition: attachment; filename=\"report.json\"\r\n")
	msg.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
	msg.WriteString(xarfB64)
	msg.WriteString("\r\n\r\n")

	// Part 4: WHOIS report
	fmt.Fprintf(&msg, "--%s\r\n", boundary)
	fmt.Fprintf(&msg, "Content-Type: text/plain; name=\"whois-%s.txt\"\r\n", ip)
	fmt.Fprintf(&msg, "Content-Disposition: attachment; filename=\"whois-%s.txt\"\r\n", ip)
	msg.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
	msg.WriteString(whoisB64)
	msg.WriteString("\r\n\r\n")

	fmt.Fprintf(&msg, "--%s--\r\n", boundary)

	return []byte(msg.String())
}

func base64Encode(data []byte) string {
	encoded := base64.StdEncoding.EncodeToString(data)
	// Wrap at 76 chars per MIME spec
	var wrapped strings.Builder
	for i := 0; i < len(encoded); i += 76 {
		end := i + 76
		if end > len(encoded) {
			end = len(encoded)
		}
		wrapped.WriteString(encoded[i:end])
		wrapped.WriteString("\r\n")
	}
	return wrapped.String()
}

func humanBytes(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%d GB (%d B)", b/(1<<30), b)
	case b >= 1<<20:
		return fmt.Sprintf("%d MB (%d B)", b/(1<<20), b)
	case b >= 1<<10:
		return fmt.Sprintf("%d KB (%d B)", b/(1<<10), b)
	default:
		return fmt.Sprintf("%d B", b)
	}
}
