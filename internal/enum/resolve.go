// Package enum implements subdomain discovery: passive certificate-transparency
// lookups, DNS brute forcing, name permutations, and subdomain-takeover checks.
package enum

import (
	"context"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// Host is a discovered subdomain with its resolution result.
type Host struct {
	Name   string   `json:"name"`
	IPs    []string `json:"ips,omitempty"`
	CNAME  string   `json:"cname,omitempty"`
	Source string   `json:"source"` // passive | brute | permutation
}

// Resolver wraps DNS lookups with a timeout and optional custom nameserver.
type Resolver struct {
	r       *net.Resolver
	timeout time.Duration
}

// NewResolver builds a resolver. If server is non-empty (host:port) it is used
// directly, otherwise the system resolver is used.
func NewResolver(server string, timeout time.Duration) *Resolver {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if server == "" {
		return &Resolver{r: net.DefaultResolver, timeout: timeout}
	}
	if !strings.Contains(server, ":") {
		server += ":53"
	}
	d := net.Dialer{Timeout: timeout}
	return &Resolver{
		timeout: timeout,
		r: &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return d.DialContext(ctx, network, server)
			},
		},
	}
}

// Resolve returns IPs (and CNAME, if any) for name, or ok=false if it does not
// resolve.
func (r *Resolver) Resolve(name string) (Host, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), r.timeout)
	defer cancel()

	ips, err := r.r.LookupHost(ctx, name)
	if err != nil || len(ips) == 0 {
		return Host{}, false
	}
	h := Host{Name: name, IPs: ips}
	if cname, err := r.r.LookupCNAME(ctx, name); err == nil {
		cname = strings.TrimSuffix(cname, ".")
		if cname != "" && !strings.EqualFold(cname, name) {
			h.CNAME = cname
		}
	}
	return h, true
}

// Candidates builds the full candidate set from a wordlist + permutations.
func Candidates(domain string, words []string, permute bool) []string {
	domain = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(domain)), "*.")
	seen := map[string]bool{}
	var out []string
	add := func(sub string) {
		sub = strings.Trim(strings.ToLower(sub), ".")
		if sub == "" {
			return
		}
		fqdn := sub + "." + domain
		if !seen[fqdn] {
			seen[fqdn] = true
			out = append(out, fqdn)
		}
	}
	for _, w := range words {
		add(w)
		if permute {
			for _, p := range permutations(w) {
				add(p)
			}
		}
	}
	sort.Strings(out)
	return out
}

// permutations expands a base label with common environment prefixes/suffixes.
func permutations(w string) []string {
	affixes := []string{"dev", "staging", "stage", "test", "qa", "uat", "prod", "admin", "api", "internal", "beta"}
	var out []string
	for _, a := range affixes {
		out = append(out, a+"-"+w, w+"-"+a, a+w, w+a)
	}
	return out
}

// BruteForce resolves every candidate concurrently and returns the live hosts.
func BruteForce(candidates []string, r *Resolver, workers int, onFound func(Host)) []Host {
	if workers <= 0 {
		workers = 50
	}
	jobs := make(chan string, workers*2)
	results := make(chan Host, workers*2)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for name := range jobs {
				if h, ok := r.Resolve(name); ok {
					h.Source = "brute"
					results <- h
				}
			}
		}()
	}
	go func() {
		for _, c := range candidates {
			jobs <- c
		}
		close(jobs)
	}()
	go func() { wg.Wait(); close(results) }()

	var out []Host
	for h := range results {
		out = append(out, h)
		if onFound != nil {
			onFound(h)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Merge de-duplicates hosts by name, preferring resolved entries and keeping the
// earliest source label.
func Merge(sets ...[]Host) []Host {
	by := map[string]Host{}
	for _, set := range sets {
		for _, h := range set {
			if existing, ok := by[h.Name]; ok {
				if len(existing.IPs) == 0 && len(h.IPs) > 0 {
					by[h.Name] = h
				}
				continue
			}
			by[h.Name] = h
		}
	}
	out := make([]Host, 0, len(by))
	for _, h := range by {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
