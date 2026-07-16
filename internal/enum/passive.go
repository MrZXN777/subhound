package enum

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// crtEntry mirrors the fields we use from a crt.sh JSON record.
type crtEntry struct {
	NameValue string `json:"name_value"`
}

// PassiveCT queries the crt.sh certificate-transparency database for every name
// ever certified under domain. This is passive OSINT — no packets touch the
// target. Returns unique subdomains.
func PassiveCT(ctx context.Context, domain string, timeout time.Duration) ([]string, error) {
	domain = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(domain)), "*.")
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)

	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "subhound/0.1 (+authorized-testing)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("crt.sh returned %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	return ParseCT(body, domain)
}

// ParseCT extracts unique in-scope subdomains from a crt.sh JSON payload. Split
// out so it can be unit-tested without network access.
func ParseCT(body []byte, domain string) ([]string, error) {
	var entries []crtEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, err
	}
	suffix := "." + strings.ToLower(domain)
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		for _, name := range strings.Split(e.NameValue, "\n") {
			name = strings.TrimSpace(strings.ToLower(name))
			name = strings.TrimPrefix(name, "*.")
			if name == "" || strings.ContainsAny(name, " @") {
				continue
			}
			if name == domain || strings.HasSuffix(name, suffix) {
				if !seen[name] {
					seen[name] = true
					out = append(out, name)
				}
			}
		}
	}
	sort.Strings(out)
	return out, nil
}
