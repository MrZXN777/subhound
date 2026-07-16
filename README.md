<div align="center">

![SUBHOUND](docs/banner.svg)

# 🐺 SUBHOUND

**Subdomain enumeration + subdomain-takeover detection. Passive CT logs, DNS brute forcing, permutations — one native binary.**

[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![Platform](https://img.shields.io/badge/Windows%2011-native%20.exe-0078D6?logo=windows11&logoColor=white)](#)
[![Zero deps](https://img.shields.io/badge/dependencies-0-ffb800)](#)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Release](https://github.com/MrZXN777/subhound/actions/workflows/release.yml/badge.svg)](https://github.com/MrZXN777/subhound/actions)

*Map a domain's attack surface, then hunt for dangling CNAMEs you can claim.*

</div>

---

> ⚠️ **Authorized testing only.** Enumerate domains you own or have **explicit written permission** to assess.

## ✨ Features

- 🛰️ **Passive discovery** — pulls every certified name from **crt.sh** certificate-transparency logs (no packets to the target)
- 💥 **DNS brute forcing** — concurrent resolver, ~250-word built-in list, or bring your own
- 🧬 **Permutations** — auto-generates `dev-`, `staging-`, `api-…` variants
- 🎯 **Takeover detection** — flags dangling CNAMEs pointing at 15+ services (GitHub Pages, S3, Heroku, Azure, Shopify, Fastly…), and **confirms** with live signature matching
- 🚀 **Fast** — bounded worker pool, custom resolver support
- 🧊 **Single static binary**, native Windows 11 (also Linux/macOS)

## 📦 Install

Download `subhound.exe` from [Releases](https://github.com/MrZXN777/subhound/releases), or build:

```bash
git clone https://github.com/MrZXN777/subhound
cd subhound
go build -ldflags "-s -w" -o subhound.exe .
```

## 🚀 Usage

```bash
# Full enum (passive + brute)
subhound -d example.com

# Add takeover detection
subhound -d example.com -takeover

# Custom wordlist + permutations + high concurrency
subhound -d example.com -w big.txt -permute -c 200

# Passive CT only (zero packets to target)
subhound -d example.com -no-brute

# Use a specific resolver, JSON output
subhound -d example.com -r 1.1.1.1 -json out.json
```

### Options

| Flag | Description | Default |
|------|-------------|---------|
| `-d` | Target domain | — |
| `-w` | Custom wordlist | built-in |
| `-r` | DNS resolver `host[:port]` | system |
| `-c` | Concurrent resolvers | `100` |
| `-permute` | Generate environment permutations | off |
| `-takeover` | Check for subdomain takeover | off |
| `-no-passive` | Skip CT lookup | off |
| `-no-brute` | Skip brute forcing | off |
| `--json` | Write JSON results | — |

## 🎯 Takeover detection

`SUBHOUND` resolves each host's CNAME and matches it against known
takeover-prone services. When a match points at an **unclaimed** resource, it
fetches the page and looks for the service's fingerprint (e.g. *"There isn't a
GitHub Pages site here"*) to mark the finding **CONFIRMED** vs **CANDIDATE**.

Supported: GitHub Pages · Amazon S3 · Heroku · Fastly · Shopify · Surge ·
Bitbucket · Ghost · Pantheon · Tumblr · Unbounce · WordPress · Azure ·
Readthedocs · Zendesk.

## 📄 License

MIT © [MrZXN777](https://github.com/MrZXN777)
