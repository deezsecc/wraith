# WRAITH
### *"it watches. it reads. it never makes a sound."*

```
  ██╗    ██╗██████╗  █████╗ ██╗████████╗██╗  ██╗
  ██║    ██║██╔══██╗██╔══██╗██║╚══██╔══╝██║  ██║
  ██║ █╗ ██║██████╔╝███████║██║   ██║   ███████║
  ██║███╗██║██╔══██╗██╔══██║██║   ██║   ██╔══██║
  ╚███╔███╔╝██║  ██║██║  ██║██║   ██║   ██║  ██║
   ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝   ╚═╝   ╚═╝  ╚═╝

  passive recon framework v2.0 — "dead air"
  certs  •  wayback  •  dns  •  favicon  •  predict
  wildcard-aware  •  private-ip detection  •  silent
```

**WRAITH** is a passive reconnaissance framework for red teamers and security researchers. It aggregates intelligence from public data sources — certificate transparency logs, the Wayback Machine, DNS records, SPF archaeology, and favicon fingerprinting — and synthesizes it into a structured, actionable threat map of a target's infrastructure.

Zero packets sent to the target. Ever.

---

## Features

**Certificate Transparency Mining**
Queries crt.sh for every certificate ever issued for a domain, extracts subdomains from SANs, builds a chronological issuance timeline, detects naming patterns and wildcard certs, and resolves live IPs with confirmation labels.

**Wayback Machine CDX Analysis**
Dumps up to 5,000 archived URLs via the CDX API, extracts subdomains, API paths, URL parameters, and interesting paths (admin panels, debug endpoints, config files, exposed tokens) — deduplicated by path, not full URL.

**DNS & SPF Archaeology**
Reads NS, MX, TXT, and DMARC records, then parses SPF `include:` directives to map the target's entire SaaS/vendor stack from a single DNS record. Detects platform verification tokens (Okta, Atlassian, Google, Apple, Stripe), checks DKIM selectors, and generates Shodan ASN pivot dorks.

**Wildcard DNS Detection**
Probes two random UUID subdomains before any enumeration begins. If either resolves, the domain is flagged as wildcard and all IPs are tracked — results are labeled `wildcard`, `confirmed`, or `private IP` accordingly. Eliminates false positives at the source.

**Private IP Detection**
Every resolved IP is checked against RFC1918 ranges. Internal hostnames leaking into public DNS are flagged as `CRITICAL` — because an intranet hostname resolving to `192.168.x.x` in public DNS is a topology disclosure, and most tools just silently swallow it.

**Favicon Hash Fingerprinting**
Fetches the favicon, computes MD5 and mmh3 hashes, and outputs ready-to-paste Shodan and Censys pivot queries. Finds every IP on the internet serving the same favicon — including unbranded staging environments, acquired-company infra, and internal dashboards with zero DNS presence.

**Pattern Predictor**
Cross-references all collected subdomains to extract environment names (`prod`, `staging`, `uat`, `qa`...), regions (`us`, `eu`, `ap`, `amer`...), and service name prefixes. Generates predicted undiscovered subdomains by combining them, then validates live — without active brute forcing.

**Actionable Intel Table**
Aggregates findings across all modules into a prioritized `CRITICAL → HIGH → MEDIUM` severity table with attack path annotations for each finding.

---

## Installation

```bash
git clone https://github.com/yourhandle/wraith
cd wraith
pip install -r requirements.txt
```

**requirements.txt**
```
rich
requests
dnspython
mmh3
```

> `dig` must be available in your PATH (standard on Linux/macOS, install `dnsutils` on Debian/Ubuntu).

---

## Usage

```bash
# full run — all modules
python passive_recon.py -d tesla.com

# handles messy input — strips scheme, www, paths automatically
python passive_recon.py -d https://www.tesla.com/whatever

# specific modules only
python passive_recon.py -d tesla.com --modules crt dns wayback

# save full JSON report
python passive_recon.py -d tesla.com --output tesla_report.json

# just certs + DNS — fastest meaningful run
python passive_recon.py -d tesla.com --modules crt dns
```

### Available Modules

| Flag | Module | What it does |
|------|--------|--------------|
| `crt` | Certificate Transparency | crt.sh subdomain mining + timeline |
| `wayback` | Wayback CDX | URL archaeology, params, interesting paths |
| `dns` | DNS & SPF | Vendor map, DMARC, DKIM, private IP detection |
| `favicon` | Favicon Fingerprinting | MD5/mmh3 hashes + Shodan/Censys pivot queries |
| `predict` | Pattern Predictor | Subdomain prediction from naming patterns |

---

## Output

WRAITH produces a rich terminal output plus an optional JSON report. The JSON includes:

```json
{
  "meta": {
    "target": "tesla.com",
    "generated_at": "2026-02-24T11:13:29+00:00",
    "tool": "passive_recon.py v2.0",
    "wildcard_dns": false,
    "wildcard_ips": []
  },
  "summary": {
    "unique_subdomains": 477,
    "all_subdomains": ["..."]
  },
  "findings": { "...per-module results..." },
  "actionable_intel": [
    {
      "severity": "HIGH",
      "type": "live high-value asset",
      "finding": "vpn.target.com (1.2.3.4)",
      "action": "Enumerate vpn for unauth/default creds"
    }
  ]
}
```

---

## What WRAITH is reading and why it matters

Most recon tools collect. WRAITH reads.

The intelligence here isn't in any single subdomain — it's in the *relationships between datasets*. A certificate timestamp tells you when a product launched. An SPF `include:` tells you what vendors they trust. A DMARC `p=none` tells you the domain is spoofable. A favicon hash tells you where their infrastructure lives even when it has no DNS. A private IP in public DNS tells you what their internal network looks like.

Some highlights from the field:

- **SPF `_spf.psm.knowbe4.com`** in a target's TXT record means they run phishing simulation training — their employees have been conditioned, their security team is aware, and KnowBe4 has visibility into their organization.
- **`github.tesla.com` subdomain cluster** issued 7 certs on the same day — Tesla runs a self-hosted GitHub Enterprise instance, and the certificate issuance burst tells you exactly when it was deployed.
- **Wildcard DNS returning RFC1918 addresses** means the company's internal hostnames are leaking naming conventions into public DNS — you now know how they name things internally.
- **Certificate issuance timeline** around acquisition dates reveals what infrastructure the parent company inherited and when they started integrating it.

---

## Version History

| Version | Codename | Notes |
|---------|----------|-------|
| v2.0 | **dead air** | Wildcard detection, private IP flagging, domain sanitization fix, deprecation fixes, JARM hint, ASN dork |
| v1.0 | — | Initial release |

---

## Methodology

```
crt.sh CT logs
    ↓ subdomains + timestamps
Wayback CDX API
    ↓ historical URLs + params
DNS TXT/MX/NS records
    ↓ SPF vendor map + DMARC posture
Favicon hash
    ↓ Shodan/Censys pivot queries
Pattern cross-reference
    ↓ predicted subdomains
─────────────────────
Wildcard filter applied throughout
Private IP detection applied throughout
─────────────────────
Actionable Intel Table
```

Every step feeds the next. You're not collecting a list — you're building a temporal, cross-referenced model of a target's infrastructure decisions.

---

## Legal & Ethics

WRAITH is designed exclusively for:
- Authorized penetration testing engagements
- Bug bounty programs within defined scope
- Security research on infrastructure you own or have written permission to assess

All data sources used are public. No packets are sent to the target domain. However, you are responsible for ensuring your use of this tool complies with applicable laws and the terms of service of the data sources queried.

---

## Contributing

PRs welcome. Planned features for v3.0:

- `--compare` flag for temporal delta analysis between runs (new subdomains, new vendors, new certs)
- SecurityTrails / DNSDB passive DNS integration
- GitHub dork pivot module (package names, internal service leakage)
- ASN expansion via ARIN/RIPE org handle pivoting
- Grayhat Warfare S3 bucket search integration

---

*WRAITH — passive recon framework*
*"dead air" — v2.0*
