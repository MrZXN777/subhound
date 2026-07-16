package enum

import (
	"context"
	"testing"
	"time"
)

func TestCandidates(t *testing.T) {
	got := Candidates("example.com", []string{"www", "api"}, false)
	want := map[string]bool{"www.example.com": true, "api.example.com": true}
	if len(got) != 2 {
		t.Fatalf("expected 2 candidates, got %d: %v", len(got), got)
	}
	for _, g := range got {
		if !want[g] {
			t.Errorf("unexpected candidate %q", g)
		}
	}
}

func TestCandidatesDedup(t *testing.T) {
	got := Candidates("example.com", []string{"www", "www", "WWW"}, false)
	if len(got) != 1 {
		t.Errorf("expected dedup to 1, got %v", got)
	}
}

func TestCandidatesPermute(t *testing.T) {
	got := Candidates("example.com", []string{"api"}, true)
	// Base + permutations must include api-dev.example.com.
	found := false
	for _, g := range got {
		if g == "api-dev.example.com" {
			found = true
		}
	}
	if !found {
		t.Errorf("permutation api-dev.example.com missing from %v", got)
	}
	if len(got) < 5 {
		t.Errorf("expected many permutations, got %d", len(got))
	}
}

func TestParseCT(t *testing.T) {
	body := []byte(`[
		{"name_value":"www.example.com\n*.example.com"},
		{"name_value":"api.example.com"},
		{"name_value":"mail.example.com"},
		{"name_value":"unrelated.other.com"},
		{"name_value":"api.example.com"}
	]`)
	got, err := ParseCT(body, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	// www, api, mail, example.com — deduped; wildcard normalized; other.com excluded.
	want := map[string]bool{
		"www.example.com":  true,
		"api.example.com":  true,
		"mail.example.com": true,
		"example.com":      true,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d names, want %d: %v", len(got), len(want), got)
	}
	for _, g := range got {
		if !want[g] {
			t.Errorf("unexpected name %q", g)
		}
	}
}

func TestMatchService(t *testing.T) {
	fp, ok := MatchService("myapp.herokuapp.com")
	if !ok || fp.Service != "Heroku" {
		t.Errorf("expected Heroku match, got %v %v", ok, fp.Service)
	}
	if _, ok := MatchService("host.example.com"); ok {
		t.Error("non-service CNAME should not match")
	}
}

func TestSignatureMatches(t *testing.T) {
	fp, _ := MatchService("x.github.io")
	if !SignatureMatches(fp, "404 There isn't a GitHub Pages site here.") {
		t.Error("expected GitHub Pages signature to match")
	}
	if SignatureMatches(fp, "welcome to my site") {
		t.Error("unrelated body should not match")
	}
}

func TestMerge(t *testing.T) {
	a := []Host{{Name: "a.example.com", Source: "passive"}}
	b := []Host{{Name: "a.example.com", IPs: []string{"1.2.3.4"}, Source: "brute"}, {Name: "b.example.com"}}
	got := Merge(a, b)
	if len(got) != 2 {
		t.Fatalf("expected 2 merged hosts, got %d", len(got))
	}
	// The resolved entry (with IPs) should win for a.example.com.
	for _, h := range got {
		if h.Name == "a.example.com" && len(h.IPs) == 0 {
			t.Error("merge should prefer resolved host with IPs")
		}
	}
}

// TestResolveLive resolves localhost — should always succeed without external DNS.
func TestResolveLive(t *testing.T) {
	r := NewResolver("", 3*time.Second)
	if _, ok := r.Resolve("localhost"); !ok {
		t.Skip("localhost did not resolve in this environment")
	}
}

func TestCheckTakeoverNoCNAME(t *testing.T) {
	if _, ok := CheckTakeover(context.Background(), Host{Name: "x.example.com"}, time.Second); ok {
		t.Error("host without CNAME should not be a takeover candidate")
	}
}
