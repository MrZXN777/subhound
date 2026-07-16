// SUBHOUND — subdomain enumeration and takeover detection.
//
// Combines passive certificate-transparency discovery with DNS brute forcing,
// name permutations, and dangling-CNAME takeover checks.
//
// Authorized testing only. Enumerate domains you own or are permitted to assess.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/MrZXN777/subhound/internal/enum"
)

const version = "0.1.0"

const banner = `
   ███████╗██╗   ██╗██████╗ ██╗  ██╗ ██████╗ ██╗   ██╗███╗   ██╗██████╗
   ██╔════╝██║   ██║██╔══██╗██║  ██║██╔═══██╗██║   ██║████╗  ██║██╔══██╗
   ███████╗██║   ██║██████╔╝███████║██║   ██║██║   ██║██╔██╗ ██║██║  ██║
   ╚════██║██║   ██║██╔══██╗██╔══██║██║   ██║██║   ██║██║╚██╗██║██║  ██║
   ███████║╚██████╔╝██████╔╝██║  ██║╚██████╔╝╚██████╔╝██║ ╚████║██████╔╝
   ╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝╚═════╝
   subdomain enum · CT logs · brute · takeover · v%s
`

func main() {
	var (
		domain    = flag.String("d", "", "target domain (e.g. example.com)")
		wordFile  = flag.String("w", "", "custom wordlist file (default: built-in)")
		resolver  = flag.String("r", "", "DNS resolver host[:port] (default: system)")
		workers   = flag.Int("c", 100, "concurrent resolvers")
		timeout   = flag.Duration("timeout", 3*time.Second, "DNS/HTTP timeout")
		noPassive = flag.Bool("no-passive", false, "skip certificate-transparency lookup")
		noBrute   = flag.Bool("no-brute", false, "skip DNS brute forcing")
		permute   = flag.Bool("permute", false, "generate environment permutations")
		takeover  = flag.Bool("takeover", false, "check resolved hosts for subdomain takeover")
		jsonOut   = flag.String("json", "", "write JSON results to file")
		showVer   = flag.Bool("version", false, "print version and exit")
	)
	flag.Usage = usage
	flag.Parse()

	if *showVer {
		fmt.Println("subhound " + version)
		return
	}
	if *domain == "" {
		usage()
		os.Exit(2)
	}

	fmt.Fprintf(os.Stderr, banner, version)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	res := enum.NewResolver(*resolver, *timeout)
	var passive, brute []enum.Host
	start := time.Now()

	// Passive CT discovery.
	if !*noPassive {
		fmt.Fprintf(os.Stderr, "  [*] querying certificate-transparency logs…\n")
		names, err := enum.PassiveCT(ctx, *domain, 25*time.Second)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  [!] passive: %v\n", err)
		} else {
			fmt.Fprintf(os.Stderr, "  [+] %d name(s) from CT logs, resolving…\n", len(names))
			passive = enum.BruteForce(names, res, *workers, nil)
			for _, h := range passive {
				h.Source = "passive"
			}
		}
	}

	// Active brute forcing.
	if !*noBrute {
		words := builtinWordlist()
		if *wordFile != "" {
			w, err := loadWords(*wordFile)
			if err != nil {
				fatal("wordlist: %v", err)
			}
			words = w
		}
		cands := enum.Candidates(*domain, words, *permute)
		fmt.Fprintf(os.Stderr, "  [*] brute forcing %d candidate(s)…\n", len(cands))
		brute = enum.BruteForce(cands, res, *workers, func(h enum.Host) {
			fmt.Printf("  \x1b[92m[+]\x1b[0m %-45s %s\n", h.Name, strings.Join(h.IPs, ", "))
		})
	}

	hosts := enum.Merge(passive, brute)
	elapsed := time.Since(start)

	fmt.Printf("\n  [+] %d live subdomain(s) in %s\n", len(hosts), elapsed.Round(time.Millisecond))

	// Takeover checks.
	var takeovers []enum.Takeover
	if *takeover {
		fmt.Fprintf(os.Stderr, "\n  [*] checking for dangling-CNAME takeovers…\n")
		for _, h := range hosts {
			if t, ok := enum.CheckTakeover(ctx, h, *timeout); ok && t.Service != "" {
				takeovers = append(takeovers, t)
				status := "\x1b[93mCANDIDATE\x1b[0m"
				if t.Confirmed {
					status = "\x1b[91mCONFIRMED\x1b[0m"
				}
				fmt.Printf("  [%s] %s → %s (%s)\n", status, t.Host, t.CNAME, t.Service)
			}
		}
		if len(takeovers) == 0 {
			fmt.Fprintf(os.Stderr, "  [+] no takeovers detected\n")
		}
	}

	if *jsonOut != "" {
		if err := writeJSON(*jsonOut, hosts, takeovers); err != nil {
			fatal("json: %v", err)
		}
		fmt.Printf("  [+] JSON → %s\n", *jsonOut)
	}
}

func loadWords(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		w := strings.TrimSpace(sc.Text())
		if w != "" && !strings.HasPrefix(w, "#") {
			out = append(out, w)
		}
	}
	return out, sc.Err()
}

func writeJSON(path string, hosts []enum.Host, takeovers []enum.Takeover) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Hosts     []enum.Host     `json:"hosts"`
		Takeovers []enum.Takeover `json:"takeovers,omitempty"`
	}{hosts, takeovers})
}

func usage() {
	fmt.Fprintf(os.Stderr, `SUBHOUND v%s — subdomain enum + takeover (authorized testing only)

USAGE:
  subhound -d <domain> [options]

EXAMPLES:
  subhound -d example.com
  subhound -d example.com -takeover
  subhound -d example.com -w custom.txt -permute -c 200
  subhound -d example.com -no-brute            # passive CT only
  subhound -d example.com -json out.json

OPTIONS:
`, version)
	flag.PrintDefaults()
}

func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "  [!] "+format+"\n", a...)
	os.Exit(1)
}
