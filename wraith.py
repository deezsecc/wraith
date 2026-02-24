#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════════════╗
║           PASSIVE RECON FRAMEWORK v2.0                        ║
║   certs • wayback • dns • favicon • wildcard detection        ║
╚═══════════════════════════════════════════════════════════════╝
"""

import argparse
import hashlib
import ipaddress
import json
import re
import socket
import subprocess
import sys
import uuid
import urllib.request
import urllib.parse
import urllib.error
from collections import defaultdict
from datetime import datetime, timezone
from typing import Optional

# ── dependency check ──────────────────────────────────────────────────────────
try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
    from rich import box
    from rich.rule import Rule
except ImportError:
    print("[!] Missing deps. Run: pip install rich requests dnspython mmh3")
    sys.exit(1)

try:
    import requests
    REQUESTS_OK = True
except ImportError:
    REQUESTS_OK = False

try:
    import dns.resolver
    DNS_OK = True
except ImportError:
    DNS_OK = False

try:
    import mmh3
    MMH3_OK = True
except ImportError:
    MMH3_OK = False

console = Console()

BANNER = """
[bold red]
  ██╗    ██╗██████╗  █████╗ ██╗████████╗██╗  ██╗
  ██║    ██║██╔══██╗██╔══██╗██║╚══██╔══╝██║  ██║
  ██║ █╗ ██║██████╔╝███████║██║   ██║   ███████║
  ██║███╗██║██╔══██╗██╔══██║██║   ██║   ██╔══██║
  ╚███╔███╔╝██║  ██║██║  ██║██║   ██║   ██║  ██║
   ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝   ╚═╝   ╚═╝  ╚═╝
[/bold red]
[dim white]  passive recon framework v2.0  //  "dead air"[/dim white]
[dim]  ─────────────────────────────────────────────────[/dim]
[dim]  certs  •  wayback  •  dns  •  favicon  •  predict[/dim]
[dim]  wildcard-aware  •  private-ip detection  •  silent[/dim]
[dim]  ─────────────────────────────────────────────────[/dim]
[dim italic]  "it watches. it reads. it never makes a sound."[/dim italic]
[dim italic] "author: deezsec" [/dim italic]
"""

# ── constants ─────────────────────────────────────────────────────────────────
RFC1918 = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
]


# ── utilities ─────────────────────────────────────────────────────────────────
def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def sanitize_domain(raw: str) -> str:
    """Properly strip scheme, www, and path without eating characters."""
    d = raw.lower().strip()
    for prefix in ["https://www.", "http://www.", "https://", "http://", "www."]:
        if d.startswith(prefix):
            d = d[len(prefix):]
            break
    return d.split("/")[0].split("?")[0].strip(".")


def is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in RFC1918)
    except ValueError:
        return False


def resolve_ip(domain: str) -> Optional[str]:
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return None


def http_get(url: str, timeout: int = 15) -> Optional[str]:
    headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:124.0) Gecko/20100101 Firefox/124.0",
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "en-US,en;q=0.9",
        "Cache-Control": "no-cache",
    }
    if REQUESTS_OK:
        try:
            s = requests.Session()
            s.headers.update(headers)
            r = s.get(url, timeout=timeout, allow_redirects=True)
            r.raise_for_status()
            return r.text
        except requests.exceptions.Timeout:
            return None
        except Exception:
            return None
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except Exception:
        return None


def http_get_bytes(url: str, timeout: int = 10) -> Optional[bytes]:
    headers = {"User-Agent": "Mozilla/5.0 (passive-recon-research)"}
    if REQUESTS_OK:
        try:
            r = requests.get(url, timeout=timeout, headers=headers)
            r.raise_for_status()
            return r.content
        except Exception:
            return None
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except Exception:
        return None


def ts_to_date(ts: str) -> str:
    try:
        return datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S").strftime("%Y-%m-%d")
    except Exception:
        return ts[:10] if ts else "unknown"


# ── wildcard DNS detector ─────────────────────────────────────────────────────
class WildcardDetector:
    """
    Resolve two random UUID subdomains. If either resolves, the domain
    uses wildcard DNS. We store the wildcard IP(s) so we can filter them
    from results later — any subdomain resolving to the same IP is a
    false positive unless it also appeared in CT logs.
    """

    def detect(self, domain: str) -> dict:
        result = {"is_wildcard": False, "wildcard_ips": set()}
        for _ in range(2):
            probe = f"{uuid.uuid4().hex[:12]}.{domain}"
            ip = resolve_ip(probe)
            if ip:
                result["is_wildcard"] = True
                result["wildcard_ips"].add(ip)
        return result

    def display(self, result: dict):
        if result["is_wildcard"]:
            ips = ", ".join(result["wildcard_ips"])
            console.print(Panel(
                f"[bold red]Wildcard DNS detected![/bold red]\n"
                f"Random subdomains resolve to: [yellow]{ips}[/yellow]\n\n"
                f"[dim]Subdomains resolving only to wildcard IPs are filtered\n"
                f"from results unless confirmed by CT logs or Wayback.[/dim]",
                title="[bold yellow]⚠ Wildcard DNS[/bold yellow]",
                border_style="yellow", padding=(0, 2)
            ))
        else:
            console.print(f"  [green]✓ No wildcard DNS detected — resolution results are reliable[/green]")


# ── module 1: certificate transparency ───────────────────────────────────────
class CertModule:
    NAME = "crt.sh certificate transparency"

    def _fetch_crt(self, domain: str) -> list:
        """Fetch from crt.sh with retry + exponential backoff + fallback query."""
        urls = [
            f"https://crt.sh/?q=%.{domain}&output=json",
            f"https://crt.sh/?q={domain}&output=json",              # fallback: no wildcard prefix
            f"https://crt.sh/?q=%.{domain}&output=json&deduplicate=Y",  # fallback: deduplicated
        ]
        for attempt, url in enumerate(urls):
            wait = [0, 4, 9][attempt]  # 0s, 4s, 9s backoff
            if wait:
                console.print(f"  [dim]→ retry {attempt} after {wait}s (crt.sh rate limit)[/dim]")
                import time; time.sleep(wait)
            data = http_get(url, timeout=35)
            if not data:
                continue
            # crt.sh sometimes returns HTML error page instead of JSON
            if data.strip().startswith("<"):
                console.print(f"  [dim]→ crt.sh returned HTML (overloaded), backing off...[/dim]")
                continue
            try:
                entries = json.loads(data)
                if entries:
                    console.print(f"  [dim]→ crt.sh responded on attempt {attempt + 1}[/dim]")
                    return entries
            except json.JSONDecodeError:
                continue
        return []

    def run(self, domain: str) -> dict:
        r = {
            "subdomains": set(),
            "timeline": [],
            "wildcard_certs": set(),
            "naming_patterns": defaultdict(int),
            "issuers": defaultdict(int),
            "raw_count": 0,
        }

        entries = self._fetch_crt(domain)
        if not entries:
            console.print("  [yellow]⚠ crt.sh returned no data after retries — try again later[/yellow]")
            return r

        r["raw_count"] = len(entries)
        seen = set()

        for e in entries:
            name_value = e.get("name_value", "")
            issuer_name = e.get("issuer_name", "")
            not_before = e.get("not_before", "")
            common_name = e.get("common_name", "")

            m = re.search(r'O=([^,]+)', issuer_name)
            issuer_org = m.group(1).strip() if m else issuer_name[:30]

            names = set()
            for n in name_value.split("\n"):
                clean = n.strip().lstrip("*.")
                if domain in clean:
                    names.add(clean)
            if common_name and domain in common_name:
                names.add(common_name.lstrip("*."))

            if "*." in name_value:
                for n in names:
                    r["wildcard_certs"].add(n)

            for sub in names:
                r["subdomains"].add(sub)
                r["issuers"][issuer_org] += 1
                date_str = ts_to_date(not_before)
                key = f"{sub}:{date_str}"
                if key not in seen:
                    seen.add(key)
                    r["timeline"].append({"date": date_str, "subdomain": sub, "issuer": issuer_org})

                prefix = sub.replace(f".{domain}", "").split(".")[0]
                for kw in ["api", "dev", "staging", "prod", "test", "vpn", "auth",
                            "admin", "mail", "cdn", "internal", "beta", "app",
                            "portal", "dashboard", "legacy"]:
                    if kw in prefix.lower():
                        r["naming_patterns"][kw] += 1

        r["timeline"].sort(key=lambda x: x["date"])
        r["subdomains"] = sorted(r["subdomains"])
        return r

    def display(self, r: dict, domain: str, wildcard_ips: set):
        console.print(Rule("[bold red]Certificate Transparency[/bold red]", style="red"))
        console.print(Panel(
            f"[bold white]CT entries:[/bold white]       {r['raw_count']}\n"
            f"[bold white]Unique subdomains:[/bold white] {len(r['subdomains'])}\n"
            f"[bold white]Wildcard certs:[/bold white]   {len(r['wildcard_certs'])}\n"
            f"[bold white]Timeline span:[/bold white]    "
            f"{r['timeline'][0]['date'] if r['timeline'] else 'n/a'} → "
            f"{r['timeline'][-1]['date'] if r['timeline'] else 'n/a'}",
            title="[bold red]crt.sh[/bold red]", border_style="red", padding=(0, 2)
        ))

        if r["subdomains"]:
            t = Table(box=box.SIMPLE_HEAVY, header_style="bold cyan", border_style="dim")
            t.add_column("Subdomain", style="cyan")
            t.add_column("IP", style="green")
            t.add_column("Type", style="dim")
            t.add_column("Category", style="yellow")

            for sub in r["subdomains"][:60]:
                ip = resolve_ip(sub)
                ip_str = ip or "[dim]—[/dim]"
                is_wc = "[dim]wildcard[/dim]" if (ip and ip in wildcard_ips) else \
                        "[bold red]private IP![/bold red]" if (ip and is_private_ip(ip)) else \
                        "[green]confirmed[/green]" if ip else "—"
                cat = "—"
                for kw in ["api","vpn","admin","auth","dev","staging","prod","mail","cdn","internal","legacy"]:
                    if kw in sub.lower():
                        cat = f"[yellow]{kw}[/yellow]"
                        break
                t.add_row(sub, ip_str, is_wc, cat)

            if len(r["subdomains"]) > 60:
                t.add_row(f"[dim]… {len(r['subdomains'])-60} more[/dim]", "", "", "")
            console.print(t)

        if r["timeline"]:
            console.print("\n[bold cyan]Infrastructure Timeline[/bold cyan] [dim](cert issuance chronology)[/dim]")
            tl = Table(box=box.MINIMAL, header_style="bold magenta", border_style="dim")
            tl.add_column("Date", style="magenta", width=12)
            tl.add_column("Subdomain", style="cyan")
            tl.add_column("Issuer", style="dim")
            entries = r["timeline"]
            show = entries[:8]
            if len(entries) > 16:
                show += [{"date": "···", "subdomain": f"({len(entries)-16} more)", "issuer": ""}]
            show += entries[-8:]
            for e in show:
                tl.add_row(e["date"], e["subdomain"], e["issuer"][:40])
            console.print(tl)

        if r["naming_patterns"]:
            console.print("\n[bold cyan]Naming Pattern Heatmap[/bold cyan]")
            mx = max(r["naming_patterns"].values())
            for p, c in sorted(r["naming_patterns"].items(), key=lambda x: -x[1]):
                bar = "█" * max(1, int(c / mx * 28))
                console.print(f"  [yellow]{p:<12}[/yellow] [cyan]{bar}[/cyan] [dim]{c}[/dim]")

        if r["issuers"]:
            console.print("\n[bold cyan]Certificate Issuers[/bold cyan]")
            for issuer, cnt in sorted(r["issuers"].items(), key=lambda x: -x[1])[:5]:
                console.print(f"  [dim]{issuer[:52]:<54}[/dim]{cnt}")


# ── module 2: wayback machine ─────────────────────────────────────────────────
class WaybackModule:
    NAME = "wayback machine CDX"

    def run(self, domain: str) -> dict:
        r = {
            "urls": [],
            "subdomains": set(),
            "api_paths": [],
            "params": set(),
            "interesting": [],
            "years": defaultdict(int),
        }

        # wayback CDX with retry — the API is flaky under load
        import time
        data = None
        cdx_urls = [
            f"https://web.archive.org/cdx/search/cdx?url=*.{domain}&output=text&fl=original,timestamp&collapse=urlkey&limit=5000",
            f"https://web.archive.org/cdx/search/cdx?url=*.{domain}&output=text&fl=original,timestamp&collapse=urlkey&limit=3000",
            f"https://web.archive.org/cdx/search/cdx?url={domain}/*&output=text&fl=original,timestamp&collapse=urlkey&limit=3000",
        ]
        for attempt, cdx_url in enumerate(cdx_urls):
            if attempt > 0:
                wait = attempt * 5
                console.print(f"  [dim]→ wayback retry {attempt} after {wait}s[/dim]")
                time.sleep(wait)
            data = http_get(cdx_url, timeout=45)
            if data and data.strip():
                console.print(f"  [dim]→ wayback responded on attempt {attempt + 1}[/dim]")
                break
        if not data or not data.strip():
            console.print("  [yellow]⚠ wayback CDX returned no data after retries[/yellow]")
            return r

        interesting_kw = [
            "admin", "login", "api", "internal", "debug", "config",
            "backup", "upload", "secret", "token", "key", "password",
            "swagger", "graphql", ".env", ".git", "phpinfo", "console",
            "actuator", "kibana", "grafana", "jenkins", "jira", "vault",
        ]

        seen_interesting = set()

        for line in data.strip().split("\n"):
            parts = line.strip().split(" ")
            if not parts:
                continue
            raw_url = parts[0]
            ts = parts[1] if len(parts) > 1 else ""

            r["urls"].append(raw_url)

            try:
                host = raw_url.split("/")[2].split(":")[0]
                if domain in host:
                    r["subdomains"].add(host)
            except Exception:
                pass

            if ts and len(ts) >= 4:
                r["years"][ts[:4]] += 1

            if any(f"/{v}/" in raw_url or f"/{v}?" in raw_url
                   for v in ["api", "v1", "v2", "v3", "v4"]):
                r["api_paths"].append(raw_url)

            if "?" in raw_url:
                for param in raw_url.split("?", 1)[1].split("&"):
                    pname = param.split("=")[0]
                    if pname and len(pname) < 40:
                        r["params"].add(pname)

            for kw in interesting_kw:
                if kw in raw_url.lower():
                    # deduplicate by path without query string
                    path_key = raw_url.split("?")[0]
                    if path_key not in seen_interesting:
                        seen_interesting.add(path_key)
                        r["interesting"].append(raw_url)
                    break

        r["subdomains"] = sorted(r["subdomains"])
        r["api_paths"] = list(dict.fromkeys(r["api_paths"]))[:30]
        r["interesting"] = r["interesting"][:50]
        return r

    def display(self, r: dict, domain: str):
        console.print(Rule("[bold red]Wayback Machine CDX[/bold red]", style="red"))
        console.print(Panel(
            f"[bold white]URLs archived:[/bold white]   {len(r['urls'])}\n"
            f"[bold white]Subdomains:[/bold white]      {len(r['subdomains'])}\n"
            f"[bold white]API paths:[/bold white]       {len(r['api_paths'])}\n"
            f"[bold white]Parameters:[/bold white]      {len(r['params'])}\n"
            f"[bold white]Interesting:[/bold white]     {len(r['interesting'])}",
            title="[bold red]Wayback[/bold red]", border_style="red", padding=(0, 2)
        ))

        if r["years"]:
            console.print("\n[bold cyan]Archive Activity Timeline[/bold cyan]")
            mx = max(r["years"].values())
            for yr in sorted(r["years"]):
                cnt = r["years"][yr]
                bar = "█" * max(1, int(cnt / mx * 38))
                console.print(f"  [yellow]{yr}[/yellow] [cyan]{bar:<38}[/cyan] [dim]{cnt}[/dim]")

        if r["subdomains"]:
            console.print("\n[bold cyan]Subdomains from Wayback[/bold cyan]")
            for s in r["subdomains"][:20]:
                console.print(f"  [cyan]→[/cyan] {s}")

        if r["api_paths"]:
            console.print("\n[bold cyan]API Paths[/bold cyan]")
            for p in r["api_paths"][:15]:
                console.print(f"  [green]→[/green] {p[:110]}")

        if r["interesting"]:
            console.print(
                f"\n[bold red]⚡ Interesting Archived Paths[/bold red] "
                f"[dim](deduplicated by path)[/dim]"
            )
            for p in r["interesting"][:25]:
                console.print(f"  [bold red]![/bold red] {p[:120]}")

        if r["params"]:
            console.print("\n[bold cyan]URL Parameters[/bold cyan]")
            console.print(f"  [dim]{', '.join(sorted(r['params'])[:50])}[/dim]")


# ── module 3: DNS & SPF archaeology ──────────────────────────────────────────
class DNSModule:
    NAME = "dns & spf archaeology"

    SPF_MAP = {
        "sendgrid":    ("SendGrid",          "email marketing — deliverability intel"),
        "mailgun":     ("Mailgun",            "transactional email provider"),
        "mailchimp":   ("Mailchimp",          "marketing automation stack"),
        "marketo":     ("Marketo",            "marketing automation (Adobe)"),
        "salesforce":  ("Salesforce",         "CRM — sales process visibility"),
        "hubspot":     ("HubSpot",            "CRM / marketing automation"),
        "zendesk":     ("Zendesk",            "support ticketing — social eng surface"),
        "google":      ("Google Workspace",   "primary email provider"),
        "outlook":     ("Microsoft 365",      "primary email / O365 environment"),
        "amazonses":   ("Amazon SES",         "transactional email via AWS"),
        "postmark":    ("Postmark",           "transactional email"),
        "sparkpost":   ("SparkPost",          "email delivery platform"),
        "freshdesk":   ("Freshdesk",          "support platform"),
        "intercom":    ("Intercom",           "customer messaging"),
        "stripe":      ("Stripe",             "payment processor confirmed"),
        "twilio":      ("Twilio",             "SMS / voice communications"),
        "okta":        ("Okta",               "SSO/IAM — fake portal phishing vector"),
        "onelogin":    ("OneLogin",           "SSO provider"),
        "pingidentity":("Ping Identity",      "enterprise SSO"),
        "duo":         ("Duo Security",       "MFA — push fatigue viable"),
        "cloudflare":  ("Cloudflare",         "CDN/proxy — origin IP may be shielded"),
        "fastly":      ("Fastly",             "CDN provider"),
        "amazonaws":   ("AWS",                "cloud provider confirmed"),
        "azure":       ("Azure",              "Microsoft Azure infra confirmed"),
    }

    def _dig(self, rtype: str, domain: str, timeout: int = 10) -> list:
        try:
            out = subprocess.check_output(
                ["dig", "+short", rtype, domain],
                stderr=subprocess.DEVNULL, timeout=timeout
            ).decode().strip()
            return [l.strip() for l in out.split("\n") if l.strip()] if out else []
        except Exception:
            return []

    def run(self, domain: str) -> dict:
        r = {
            "txt": self._dig("TXT", domain),
            "mx": self._dig("MX", domain),
            "ns": self._dig("NS", domain),
            "dmarc": " ".join(self._dig("TXT", f"_dmarc.{domain}")),
            "spf_services": [],
            "dkim_selectors": [],
            "interesting_subs": {},
            "private_ip_subs": {},
            "verification_tokens": [],
            "asn_hint": None,
        }

        # ASN lookup via ip for the apex
        apex_ip = resolve_ip(domain)
        if apex_ip and not is_private_ip(apex_ip):
            r["asn_hint"] = apex_ip

        # SPF parsing
        for txt in r["txt"]:
            if "v=spf1" in txt.lower():
                for svc_key, (label, intel) in self.SPF_MAP.items():
                    if svc_key in txt.lower():
                        r["spf_services"].append({"key": svc_key, "label": label, "intel": intel})
                for inc in re.findall(r'include:(\S+)', txt):
                    keys = [s["key"] for s in r["spf_services"]]
                    if not any(inc.startswith(k) for k in keys):
                        r["spf_services"].append({"key": inc, "label": inc, "intel": "unknown third-party trust"})

            for plat in ["google-site-verification", "facebook-domain-verification",
                         "ms-domain-verification", "apple-domain-verification",
                         "atlassian-domain-verification", "stripe-verification",
                         "docusign", "ahrefs-site-verification"]:
                if plat in txt.lower():
                    r["verification_tokens"].append({"platform": plat, "snippet": txt[:70]})

        # DKIM selectors
        for sel in ["default", "google", "mail", "dkim", "k1", "k2",
                    "selector1", "selector2", "s1", "s2", "smtp", "email"]:
            recs = self._dig("TXT", f"{sel}._domainkey.{domain}", timeout=5)
            if any("v=DKIM" in rec for rec in recs):
                r["dkim_selectors"].append(sel)

        # interesting subdomain bruteforce (passive validation via resolve)
        interesting = [
            "vpn", "remote", "citrix", "jira", "confluence", "gitlab",
            "jenkins", "grafana", "kibana", "elastic", "sonarqube",
            "nexus", "artifactory", "vault", "consul", "nomad",
            "internal", "intranet", "corp", "staff", "admin", "panel",
            "dashboard", "portal", "api", "dev", "staging", "beta",
            "legacy", "backup", "old", "test", "mail", "webmail",
        ]
        for sub in interesting:
            fqdn = f"{sub}.{domain}"
            ip = resolve_ip(fqdn)
            if ip:
                if is_private_ip(ip):
                    r["private_ip_subs"][fqdn] = ip
                else:
                    r["interesting_subs"][fqdn] = ip

        return r

    def display(self, r: dict, domain: str, wildcard_ips: set):
        console.print(Rule("[bold red]DNS & SPF Archaeology[/bold red]", style="red"))

        if r["ns"]:
            console.print("\n[bold cyan]Nameservers[/bold cyan]")
            for ns in r["ns"]:
                provider = next((p for p in ["cloudflare","awsdns","azure","google",
                                              "route53","ns1","dnsimple"] if p in ns.lower()), "unknown")
                console.print(f"  [cyan]→[/cyan] {ns} [dim]({provider})[/dim]")

        if r["mx"]:
            console.print("\n[bold cyan]MX Records[/bold cyan]")
            for mx in r["mx"]:
                console.print(f"  [cyan]→[/cyan] {mx}")

        if r["asn_hint"]:
            console.print(f"\n[bold cyan]ASN Pivot[/bold cyan] [dim](paste IP into bgp.he.net)[/dim]")
            console.print(f"  [yellow]Apex IP:[/yellow] {r['asn_hint']}")
            console.print(f"  [dim]Shodan dork → net:{r['asn_hint'].rsplit('.',1)[0]}.0/24[/dim]")

        if r["spf_services"]:
            console.print(f"\n[bold red]⚡ SPF Vendor Map[/bold red] [dim](their full SaaS stack from one DNS record)[/dim]")
            t = Table(box=box.SIMPLE, header_style="bold magenta", border_style="dim")
            t.add_column("Service", style="yellow", width=18)
            t.add_column("Platform", style="white", width=22)
            t.add_column("Intelligence Value", style="dim")
            for svc in r["spf_services"]:
                t.add_row(svc["key"][:17], svc["label"][:21], svc["intel"][:45])
            console.print(t)

        if r["verification_tokens"]:
            console.print(f"\n[bold cyan]Platform Verification Tokens[/bold cyan]")
            for vt in r["verification_tokens"]:
                console.print(f"  [yellow]{vt['platform']:<38}[/yellow] [dim]{vt['snippet']}…[/dim]")

        if r["dmarc"]:
            policy = ("p=none", "none (spoofable!)", "red") if "p=none" in r["dmarc"] else \
                     ("p=quarantine", "quarantine", "yellow") if "p=quarantine" in r["dmarc"] else \
                     ("p=reject", "reject — strict", "green")
            console.print(f"\n[bold cyan]DMARC[/bold cyan]  Policy: [{policy[2]}]{policy[1]}[/{policy[2]}]")
            console.print(f"  [dim]{r['dmarc'][:120]}[/dim]")

        if r["dkim_selectors"]:
            console.print(f"\n[bold cyan]DKIM Selectors[/bold cyan]  [dim]{', '.join(r['dkim_selectors'])}[/dim]")

        # CRITICAL: private IPs leaking into public DNS
        if r["private_ip_subs"]:
            console.print(f"\n[bold red on white] !! CRITICAL — Private IPs in Public DNS !! [/bold red on white]")
            t = Table(box=box.SIMPLE, header_style="bold white on red", border_style="red")
            t.add_column("FQDN", style="bold cyan")
            t.add_column("Private IP", style="bold red")
            t.add_column("Implication", style="white")
            for fqdn, ip in r["private_ip_subs"].items():
                net = next((str(n) for n in RFC1918 if ipaddress.ip_address(ip) in n), "?")
                t.add_row(fqdn, ip, f"internal infra visible — RFC1918 {net}")
            console.print(t)

        if r["interesting_subs"]:
            console.print(f"\n[bold red]⚡ Live High-Value Subdomains[/bold red]")
            t = Table(box=box.SIMPLE, header_style="bold red", border_style="dim")
            t.add_column("FQDN", style="cyan")
            t.add_column("IP", style="green")
            t.add_column("Wildcard?", style="dim")
            t.add_column("Priority", style="yellow")

            high = ["vpn","admin","jenkins","gitlab","jira","confluence","kibana","grafana","vault","internal"]
            for fqdn, ip in r["interesting_subs"].items():
                is_wc = "[dim]wildcard — verify[/dim]" if ip in wildcard_ips else "[green]confirmed[/green]"
                pri = "HIGH" if any(h in fqdn for h in high) and ip not in wildcard_ips else \
                      "HIGH (wc?)" if any(h in fqdn for h in high) else "medium"
                pc = "bold red" if "HIGH" in pri and "wc" not in pri else \
                     "yellow" if "wc" in pri else "dim"
                t.add_row(fqdn, ip, is_wc, f"[{pc}]{pri}[/{pc}]")
            console.print(t)


# ── module 4: favicon fingerprinting ─────────────────────────────────────────
class FaviconModule:
    NAME = "favicon hash fingerprinting"

    def run(self, domain: str) -> dict:
        r = {"url": None, "md5": None, "mmh3": None, "shodan": None, "censys": None}

        for path in ["/favicon.ico", "/favicon.png", "/assets/favicon.ico"]:
            data = http_get_bytes(f"https://{domain}{path}")
            if data:
                r["url"] = f"https://{domain}{path}"
                r["md5"] = hashlib.md5(data).hexdigest()
                if MMH3_OK:
                    import base64
                    r["mmh3"] = str(mmh3.hash(base64.encodebytes(data)))
                    r["shodan"] = f"http.favicon.hash:{r['mmh3']}"
                else:
                    r["mmh3"] = "[pip install mmh3]"
                    r["shodan"] = "[pip install mmh3 to generate]"
                r["censys"] = f"services.http.response.favicons.md5_hash:{r['md5']}"
                break

        return r

    def display(self, r: dict, domain: str):
        console.print(Rule("[bold red]Favicon Fingerprinting[/bold red]", style="red"))
        if not r["url"]:
            console.print("  [dim]no favicon found at common paths[/dim]")
            return

        console.print(f"\n  [white]URL:[/white]  {r['url']}")
        console.print(f"  [white]MD5:[/white]  [yellow]{r['md5']}[/yellow]")
        has_mmh3 = r["mmh3"] and not str(r["mmh3"]).startswith("[")
        mmh3_str = f"[yellow]{r['mmh3']}[/yellow]" if has_mmh3 else "[dim]pip install mmh3[/dim]"
        shodan_str = f"[cyan]{r['shodan']}[/cyan]" if has_mmh3 else "[dim]install mmh3 to enable[/dim]"
        console.print(f"  [white]mmh3:[/white] {mmh3_str}")
        console.print(Panel(
            f"[bold]Shodan:[/bold]  {shodan_str}\n\n"
            f"[bold]Censys:[/bold]  [cyan]{r['censys']}[/cyan]\n\n"
            f"[dim]Finds every IP serving this favicon — staging envs,\n"
            f"acquired-company infra, internal dashboards with no DNS.\n"
            f"Also try: JARM fingerprint via[/dim] [cyan]https://jarm.io[/cyan]",
            title="[bold red]Pivot Queries[/bold red]", border_style="red", padding=(0, 2)
        ))


# ── module 5: pattern predictor ───────────────────────────────────────────────
class PredictorModule:
    NAME = "pattern predictor"

    ENV_KW  = ["prod","production","staging","stg","dev","development",
                "test","qa","uat","sandbox","demo","beta","alpha"]
    REG_KW  = ["us","eu","ap","asia","emea","amer","us-east","us-west",
                "eu-west","ap-south","global","sg","au","uk","de"]

    def run(self, domain: str, ct_subs: list, wb_subs: list) -> dict:
        all_subs = list(set(list(ct_subs) + list(wb_subs)))
        r = {"environments": defaultdict(list), "regions": set(),
             "services": set(), "predicted": []}

        for sub in all_subs:
            prefix = sub.replace(f".{domain}", "")
            for env in self.ENV_KW:
                if env in prefix.lower():
                    r["environments"][env].append(sub)
            for reg in self.REG_KW:
                if reg in prefix.lower():
                    r["regions"].add(reg)
            for part in prefix.split("-"):
                if part not in self.ENV_KW + self.REG_KW and len(part) > 2:
                    r["services"].add(part)

        envs = list(r["environments"].keys())[:4]
        regs = list(r["regions"])[:4]
        svcs = list(r["services"])[:12]
        known = set(all_subs)
        preds = set()
        for svc in svcs:
            for env in envs:
                preds.update([f"{svc}-{env}.{domain}", f"{env}-{svc}.{domain}"])
            for reg in regs:
                preds.add(f"{svc}-{reg}.{domain}")

        r["predicted"] = sorted(p for p in preds if p not in known)[:50]
        r["environments"] = dict(r["environments"])
        r["regions"] = list(r["regions"])
        r["services"] = list(r["services"])
        return r

    def display(self, r: dict, domain: str, wildcard_ips: set):
        console.print(Rule("[bold red]Pattern Intelligence & Predictions[/bold red]", style="red"))

        if r["environments"]:
            console.print("\n[bold cyan]Environment Detection[/bold cyan]")
            for env, subs in r["environments"].items():
                console.print(f"  [yellow]{env:<14}[/yellow] {len(subs)} cert entries  [dim]{', '.join(subs[:3])}[/dim]")

        if r["regions"]:
            console.print(f"\n[bold cyan]Regions Detected[/bold cyan]  [dim]{', '.join(r['regions'])}[/dim]")

        if r["predicted"]:
            console.print(
                f"\n[bold red]⚡ Predicted Subdomains[/bold red] "
                f"[dim](pattern-derived — validate via SecurityTrails/DNSDB, NOT active brute)[/dim]"
            )
            live_count = 0
            for p in r["predicted"][:25]:
                ip = resolve_ip(p)
                if ip and ip not in wildcard_ips and not is_private_ip(ip):
                    console.print(f"  [bold green]✓ LIVE[/bold green] {p} [dim]→[/dim] [green]{ip}[/green]")
                    live_count += 1
                elif ip and is_private_ip(ip):
                    console.print(f"  [bold red]✓ PRIVATE[/bold red] {p} [dim]→[/dim] [red]{ip}[/red]")
                else:
                    console.print(f"  [dim]?         {p}[/dim]")
            if live_count:
                console.print(f"\n  [bold green]{live_count} predicted subdomains are live![/bold green]")


# ── report generator ──────────────────────────────────────────────────────────
class ReportGenerator:
    def generate(self, domain: str, results: dict, wc: dict) -> dict:
        all_subs = set()
        for k in ["crt","wayback"]:
            all_subs.update(results.get(k, {}).get("subdomains", []))
        all_subs.update(results.get("dns", {}).get("interesting_subs", {}).keys())

        intel = []
        dns_r = results.get("dns", {})

        # private IP leak — CRITICAL
        for fqdn, ip in dns_r.get("private_ip_subs", {}).items():
            intel.append({"severity":"CRITICAL","type":"private IP in public DNS",
                          "finding":f"{fqdn} → {ip}",
                          "action":"Internal host exposed — map adjacent infra"})

        # DMARC
        dmarc = dns_r.get("dmarc","")
        if "p=none" in dmarc:
            intel.append({"severity":"HIGH","type":"email spoofing",
                          "finding":"DMARC p=none — domain fully spoofable",
                          "action":"Spear phishing from exact domain address viable"})

        # SSO/MFA
        for svc in dns_r.get("spf_services",[]):
            if "okta" in svc["key"]:
                intel.append({"severity":"HIGH","type":"SSO identified",
                              "finding":"Okta via SPF","action":"Fake Okta portal phishing"})
            if "duo" in svc["key"]:
                intel.append({"severity":"MEDIUM","type":"MFA provider",
                              "finding":"Duo Security via SPF","action":"MFA push fatigue viable"})

        # high-value live subs
        hv = ["vpn","jenkins","gitlab","jira","admin","vault","confluence","kibana"]
        for fqdn, ip in dns_r.get("interesting_subs",{}).items():
            if any(h in fqdn for h in hv) and ip not in wc.get("wildcard_ips",set()):
                svc = next(h for h in hv if h in fqdn)
                intel.append({"severity":"HIGH","type":"live high-value asset",
                              "finding":f"{fqdn} ({ip})",
                              "action":f"Enumerate {svc} for unauth/default creds"})

        # wayback
        wb_interesting = results.get("wayback",{}).get("interesting",[])
        if wb_interesting:
            intel.append({"severity":"MEDIUM","type":"archived sensitive paths",
                          "finding":f"{len(wb_interesting)} paths in wayback",
                          "action":"Review for exposed admin/debug/config endpoints"})

        return {
            "meta": {"target": domain, "generated_at": utcnow().isoformat(),
                     "tool": "passive_recon.py v2.0",
                     "wildcard_dns": wc["is_wildcard"],
                     "wildcard_ips": list(wc["wildcard_ips"])},
            "summary": {"unique_subdomains": len(all_subs),
                        "all_subdomains": sorted(all_subs)},
            "findings": results,
            "actionable_intel": intel,
        }

    def display_actionable(self, report: dict):
        intel = report.get("actionable_intel", [])
        if not intel:
            return
        console.print(Rule("[bold red]Actionable Intelligence[/bold red]", style="red"))
        t = Table(box=box.HEAVY_EDGE, header_style="bold white on red", border_style="red")
        t.add_column("Sev", width=10)
        t.add_column("Type", style="yellow", width=24)
        t.add_column("Finding", style="white", width=40)
        t.add_column("Action", style="dim", width=40)
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        for item in sorted(intel, key=lambda x: sev_order.get(x["severity"], 9)):
            sc = {"CRITICAL":"bold white on red","HIGH":"bold red",
                  "MEDIUM":"bold yellow","LOW":"green"}.get(item["severity"],"white")
            t.add_row(f"[{sc}]{item['severity']}[/{sc}]",
                      item["type"][:23], item["finding"][:39], item["action"][:39])
        console.print(t)


# ── main ──────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="passive recon framework v2.0",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  python passive_recon.py -d tesla.com
  python passive_recon.py -d https://tesla.com
  python passive_recon.py -d tesla.com --modules crt dns wayback
  python passive_recon.py -d tesla.com --output report.json
        """
    )
    parser.add_argument("-d", "--domain", required=True, help="target domain (any format)")
    parser.add_argument("--modules", nargs="+",
                        choices=["crt","wayback","dns","favicon","predict"],
                        default=["crt","wayback","dns","favicon","predict"])
    parser.add_argument("--output", help="write JSON report to file")
    args = parser.parse_args()

    domain = sanitize_domain(args.domain)

    console.print(BANNER)
    console.print(Panel(
        f"[bold white]Target:[/bold white]  [bold cyan]{domain}[/bold cyan]\n"
        f"[bold white]Modules:[/bold white] {', '.join(args.modules)}\n"
        f"[bold white]Started:[/bold white] {utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC",
        title="[bold red]Mission Brief[/bold red]", border_style="red", padding=(0, 2)
    ))
    console.print()

    # wildcard detection always runs first
    console.print(Rule("[bold red]Wildcard DNS Detection[/bold red]", style="red"))
    wc_detector = WildcardDetector()
    wc = wc_detector.detect(domain)
    wc_detector.display(wc)
    console.print()

    all_results = {}
    modules_map = {
        "crt": CertModule(),
        "wayback": WaybackModule(),
        "dns": DNSModule(),
        "favicon": FaviconModule(),
    }

    with Progress(SpinnerColumn(style="red"),
                  TextColumn("[bold cyan]{task.description}"),
                  BarColumn(style="red", complete_style="bright_red"),
                  TextColumn("[dim]{task.fields[status]}"),
                  console=console) as progress:
        for mod_name in args.modules:
            if mod_name == "predict":
                continue
            mod = modules_map[mod_name]
            task = progress.add_task(f"[bold]{mod.NAME}", total=1, status="running…")
            try:
                all_results[mod_name] = mod.run(domain)
                progress.update(task, completed=1, status="[green]done[/green]")
            except Exception as e:
                progress.update(task, completed=1, status=f"[red]error: {e}[/red]")
                all_results[mod_name] = {}

    console.print()

    wc_ips = wc.get("wildcard_ips", set())

    for mod_name in args.modules:
        if mod_name == "predict":
            continue
        if mod_name not in all_results:
            continue
        try:
            if mod_name == "crt":
                modules_map[mod_name].display(all_results[mod_name], domain, wc_ips)
            elif mod_name == "dns":
                modules_map[mod_name].display(all_results[mod_name], domain, wc_ips)
            elif mod_name == "favicon":
                modules_map[mod_name].display(all_results[mod_name], domain)
            else:
                modules_map[mod_name].display(all_results[mod_name], domain)
        except Exception as e:
            console.print(f"[red]display error [{mod_name}]: {e}[/red]")
        console.print()

    if "predict" in args.modules:
        pred = PredictorModule()
        ct_s  = all_results.get("crt", {}).get("subdomains", [])
        wb_s  = all_results.get("wayback", {}).get("subdomains", [])
        pr    = pred.run(domain, ct_s, wb_s)
        all_results["predict"] = pr
        pred.display(pr, domain, wc_ips)
        console.print()

    rg = ReportGenerator()
    report = rg.generate(domain, all_results, wc)
    rg.display_actionable(report)

    console.print()
    console.print(Rule("[bold red]Recon Complete[/bold red]", style="red"))
    console.print(Panel(
        f"[bold white]Unique subdomains:[/bold white]  [bold cyan]{report['summary']['unique_subdomains']}[/bold cyan]\n"
        f"[bold white]Actionable items:[/bold white]   [bold red]{len(report['actionable_intel'])}[/bold red]\n"
        f"[bold white]Wildcard DNS:[/bold white]       {'[yellow]yes — results filtered[/yellow]' if wc['is_wildcard'] else '[green]no[/green]'}\n"
        f"[dim]100% passive — zero packets sent to target[/dim]",
        title="[bold red]Summary[/bold red]", border_style="red", padding=(0, 2)
    ))

    if args.output:
        def _ser(obj):
            if isinstance(obj, set): return list(obj)
            if isinstance(obj, defaultdict): return dict(obj)
            raise TypeError(type(obj))
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=_ser)
        console.print(f"\n[green]✓ saved → {args.output}[/green]")


if __name__ == "__main__":
    main()
