package enum

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"strings"
	"time"
)

// Fingerprint identifies a third-party service that is vulnerable to subdomain
// takeover when a dangling CNAME points at it and the service returns a known
// "not-claimed" response.
type Fingerprint struct {
	Service   string
	CNAMEs    []string // CNAME substrings that indicate this service
	Signature string   // body substring proving the resource is unclaimed
}

// fingerprints is a curated set of well-known takeover signatures.
var fingerprints = []Fingerprint{
	{"GitHub Pages", []string{"github.io"}, "There isn't a GitHub Pages site here"},
	{"Amazon S3", []string{"s3.amazonaws.com", "s3-website"}, "NoSuchBucket"},
	{"Heroku", []string{"herokuapp.com", "herokudns.com"}, "No such app"},
	{"Fastly", []string{"fastly.net"}, "Fastly error: unknown domain"},
	{"Shopify", []string{"myshopify.com"}, "Sorry, this shop is currently unavailable"},
	{"Surge.sh", []string{"surge.sh"}, "project not found"},
	{"Bitbucket", []string{"bitbucket.io"}, "Repository not found"},
	{"Ghost", []string{"ghost.io"}, "The thing you were looking for is no longer here"},
	{"Pantheon", []string{"pantheonsite.io"}, "The gods are wise"},
	{"Tumblr", []string{"domains.tumblr.com"}, "Whatever you were looking for doesn't currently exist"},
	{"Unbounce", []string{"unbouncepages.com"}, "The requested URL was not found on this server"},
	{"Wordpress", []string{"wordpress.com"}, "Do you want to register"},
	{"Azure", []string{"azurewebsites.net", "cloudapp.azure.com", "trafficmanager.net"}, "404 Web Site not found"},
	{"Readthedocs", []string{"readthedocs.io"}, "unknown to Read the Docs"},
	{"Zendesk", []string{"zendesk.com"}, "Help Center Closed"},
}

// Takeover is a potential subdomain-takeover finding.
type Takeover struct {
	Host      string `json:"host"`
	CNAME     string `json:"cname"`
	Service   string `json:"service"`
	Confirmed bool   `json:"confirmed"` // signature matched in the live response
}

// MatchService returns the fingerprint whose CNAME pattern matches, if any.
func MatchService(cname string) (Fingerprint, bool) {
	cname = strings.ToLower(cname)
	for _, fp := range fingerprints {
		for _, pat := range fp.CNAMEs {
			if strings.Contains(cname, pat) {
				return fp, true
			}
		}
	}
	return Fingerprint{}, false
}

// SignatureMatches reports whether a service's unclaimed-resource signature is
// present in a response body.
func SignatureMatches(fp Fingerprint, body string) bool {
	return strings.Contains(body, fp.Signature)
}

// CheckTakeover inspects a host with a CNAME: if it points at a known service,
// it fetches the page and looks for the unclaimed signature.
func CheckTakeover(ctx context.Context, h Host, timeout time.Duration) (Takeover, bool) {
	if h.CNAME == "" {
		return Takeover{}, false
	}
	fp, ok := MatchService(h.CNAME)
	if !ok {
		return Takeover{}, false
	}
	t := Takeover{Host: h.Name, CNAME: h.CNAME, Service: fp.Service}

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	for _, scheme := range []string{"https://", "http://"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+h.Name, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "subhound/0.1 (+authorized-testing)")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		resp.Body.Close()
		if SignatureMatches(fp, string(body)) {
			t.Confirmed = true
			return t, true
		}
	}
	// CNAME matched a takeover-prone service but signature not confirmed — still
	// worth reporting as a candidate.
	return t, true
}
