package main

import (
	_ "embed"
	"strings"
)

//go:embed data/wordlist.txt
var builtinWordlistRaw string

// builtinWordlist returns the embedded default subdomain wordlist.
func builtinWordlist() []string {
	var out []string
	for _, ln := range strings.Split(builtinWordlistRaw, "\n") {
		ln = strings.TrimSpace(ln)
		if ln != "" && !strings.HasPrefix(ln, "#") {
			out = append(out, ln)
		}
	}
	return out
}
