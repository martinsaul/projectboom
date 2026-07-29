package abuse

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"boomgate-http/internal/ipcache"
)

type RDAPResult struct {
	AbuseEmail string
	RawJSON    []byte
	Network    string
	Handle     string
	StartAddr  string
	EndAddr    string
	Country    string
}

type RDAPClient struct {
	cache  *ipcache.Cache[*RDAPResult]
	client *http.Client
}

func NewRDAPClient(cacheTTL time.Duration) *RDAPClient {
	return &RDAPClient{
		cache: ipcache.New[*RDAPResult](cacheTTL),
		client: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

func (c *RDAPClient) Lookup(ip string) (*RDAPResult, error) {
	if cached, ok := c.cache.Get(ip); ok {
		return cached, nil
	}

	resp, err := c.client.Get("https://rdap.org/ip/" + ip)
	if err != nil {
		return nil, fmt.Errorf("rdap request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1MB max
	if err != nil {
		return nil, fmt.Errorf("rdap read: %w", err)
	}

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("rdap status %d for %s", resp.StatusCode, ip)
	}

	result := &RDAPResult{RawJSON: body}
	parseRDAP(body, result)

	if result.AbuseEmail == "" {
		slog.Debug("no abuse email found in RDAP", "ip", ip)
	}

	c.cache.Set(ip, result)
	return result, nil
}

func parseRDAP(data []byte, result *RDAPResult) {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return
	}

	if v, ok := doc["name"].(string); ok {
		result.Network = v
	}
	if v, ok := doc["handle"].(string); ok {
		result.Handle = v
	}
	if v, ok := doc["startAddress"].(string); ok {
		result.StartAddr = v
	}
	if v, ok := doc["endAddress"].(string); ok {
		result.EndAddr = v
	}
	if v, ok := doc["country"].(string); ok {
		result.Country = v
	}

	// Recursively find the abuse entity and extract email from vCard
	result.AbuseEmail = findAbuseEmail(doc)
}

func findAbuseEmail(obj map[string]any) string {
	entities, ok := obj["entities"].([]any)
	if !ok {
		return ""
	}

	for _, e := range entities {
		entity, ok := e.(map[string]any)
		if !ok {
			continue
		}

		// Check roles
		roles, _ := entity["roles"].([]any)
		isAbuse := false
		for _, r := range roles {
			if s, ok := r.(string); ok && strings.EqualFold(s, "abuse") {
				isAbuse = true
				break
			}
		}

		if isAbuse {
			if email := extractEmailFromVCard(entity); email != "" {
				return email
			}
		}

		// Recurse into nested entities
		if email := findAbuseEmail(entity); email != "" {
			return email
		}
	}
	return ""
}

func extractEmailFromVCard(entity map[string]any) string {
	vcard, ok := entity["vcardArray"].([]any)
	if !ok || len(vcard) < 2 {
		return ""
	}
	fields, ok := vcard[1].([]any)
	if !ok {
		return ""
	}
	for _, f := range fields {
		field, ok := f.([]any)
		if !ok || len(field) < 4 {
			continue
		}
		if name, ok := field[0].(string); ok && name == "email" {
			if email, ok := field[3].(string); ok {
				return email
			}
		}
	}
	return ""
}

// FormatWhoisReport generates a human-readable RDAP registration report.
func FormatWhoisReport(ip string, r *RDAPResult) string {
	var b strings.Builder
	b.WriteString("RDAP IP Registration Report\n")
	b.WriteString("===========================\n\n")
	fmt.Fprintf(&b, "Network:    %s\n", orNA(r.Network))
	fmt.Fprintf(&b, "Handle:     %s\n", orNA(r.Handle))
	fmt.Fprintf(&b, "Range:      %s - %s\n", orNA(r.StartAddr), orNA(r.EndAddr))
	fmt.Fprintf(&b, "Country:    %s\n", orNA(r.Country))
	fmt.Fprintf(&b, "\nAbuse Contact: %s\n", orNA(r.AbuseEmail))
	fmt.Fprintf(&b, "\nQuery URL:  https://rdap.org/ip/%s\n", ip)
	fmt.Fprintf(&b, "Generated:  %s\n", time.Now().UTC().Format(time.RFC3339))
	return b.String()
}

func orNA(s string) string {
	if s == "" {
		return "N/A"
	}
	return s
}
