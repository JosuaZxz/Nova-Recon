#!/usr/bin/env python3
"""
NOVA v2.2 - Intelligent Recon, AI Validation Gate & Report Generator
====================================================================
Alur otomatis per program:
  monitor  -> discovery pasif (crt.sh + subdomain.center + OTX [+ subfinder]),
              filter scope & !exclude, antrean lossless (state/<program>.queue.txt)
  probe    -> probe host + smart same-host redirect follower (hingga 3 hop),
              ekstrak bundle JS (<script src> & modulepreload), simpan state/<program>.hosts.json
  verify   -> cek non-destruktif berbukti lengkap (double-tap exposure, dual-DoH claimable takeover,
              CORS+credentials, GraphQL schema/mutation extractor, JS secret high-entropy)
              + AI Validation Gate (GROQ_API_KEY) -> drop FP, generate REPORT-*.md siap kirim
  diff     -> pantau perubahan host lama (403/404->200) & diff JS bundle (API/GraphQL baru)
              + AI Validation Gate -> generate REPORT-*.md siap kirim
  brief    -> kirim ringkasan + lampiran dokumen REPORT-*.md langsung ke Telegram

Deps: requests (satu-satunya dependency eksternal).
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import random
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
from urllib.parse import urljoin, urlparse
import zlib

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from ai_brief import (  # noqa: E402
    ALLOWED_REPORT_SEVERITIES,
    ai_classify_json_response,
    ai_hunt_js_bundle,
    ai_suggest_host_paths,
    is_public_blockchain_or_ticker_json,
    is_public_guest_jwt as _is_public_guest_jwt,
    render_markdown_report,
    summarize_findings,
    validate_and_draft_report,
)
from js_intel import (  # noqa: E402
    FP_CONTEXT_HINTS,
    HIGH_SIGNAL_ROUTE_KW,
    _has_real_entropy,
    canonical_js_key,
    diff_js_bundle,
    extract_cloud_urls,
    extract_first_party_sourcemap_code,
    extract_high_signal_snippets,
    extract_in_scope_hosts_and_urls,
    extract_inline_state,
    extract_js_intel,
    extract_manifest_and_chunk_urls,
    extract_npm_package_candidates,
    extract_supabase_configs,
    is_public_client_key,
    is_vendor_js,
    load_js_state,
    normalize_parameterized_routes,
    redact,
    save_js_state,
    scan_js_secrets,
)
from scope_guard import (  # noqa: E402
    ProgramPolicy,
    audit_target_file,
    load_focus_programs,
    load_program_policy,
)
from secret_verify import verify_credential_status  # noqa: E402

try:
    import requests
except ImportError:
    print("[!] requests belum terpasang: pip install requests")
    sys.exit(1)

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT = SCRIPTS_DIR.parent
TARGETS_DIR = ROOT / "targets"
STATE_DIR = ROOT / "state"
DATA_DIR = ROOT / "data"
FINDINGS_DIR = ROOT / "findings"

UA = os.environ.get(
    "NOVA_UA",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
)
try:
    EXTRA_HEADERS = json.loads(os.environ.get("NOVA_EXTRA_HEADERS", "{}"))
    if not isinstance(EXTRA_HEADERS, dict):
        EXTRA_HEADERS = {}
except Exception:
    EXTRA_HEADERS = {}

MAX_CONC = int(os.environ.get("NOVA_MAX_CONC", "12"))
REQ_DELAY = float(os.environ.get("NOVA_REQ_DELAY", "0.12"))
CONNECT_TIMEOUT = int(os.environ.get("NOVA_CONNECT_TIMEOUT", "4"))
HTTP_TIMEOUT = int(os.environ.get("NOVA_TIMEOUT", "9"))
socket.setdefaulttimeout(HTTP_TIMEOUT)
PER_HOST_CAP = int(os.environ.get("NOVA_PER_HOST_CAP", "65"))
MAX_NEW_PROBE = int(os.environ.get("NOVA_MAX_NEW_PROBE", "250"))
MAX_JS_FETCH = int(os.environ.get("NOVA_MAX_JS", "150"))
DIFF_BUDGET = int(os.environ.get("NOVA_DIFF_BUDGET", "60"))
PASSIVE_TTL_HOURS = float(os.environ.get("NOVA_PASSIVE_TTL_HOURS", "6"))
JS_SWEEP_CAP = int(os.environ.get("NOVA_JS_SWEEP_CAP", "30"))
PROBE_BUDGET = int(os.environ.get("NOVA_PROBE_BUDGET", "110"))
VERIFY_BUDGET = int(os.environ.get("NOVA_VERIFY_BUDGET", "175"))
MAX_TRACKED_HOSTS = int(os.environ.get("NOVA_MAX_TRACKED_HOSTS", "2500"))
SEED_CAP = int(os.environ.get("NOVA_SEED_CAP", "1000"))
ALT_PORT_CAP = int(os.environ.get("NOVA_ALT_PORT_CAP", "25"))
ALT_WEB_PORTS = (
    (8080, "http"),
    (8443, "https"),
    (8000, "http"),
    (8888, "http"),
    (9000, "http"),
    (9090, "http"),
    (9200, "http"),
    (3000, "http"),
    (5601, "http"),
    (15672, "http"),
    (5555, "http"),
    (7860, "http"),
    (6333, "http"),
    (11434, "http"),
)

TG_TOKEN = os.environ.get("TELEGRAM_TOKEN", "").strip()
TG_GENERAL = os.environ.get("TELEGRAM_GENERAL_ID", "").strip()
TG_DATA = os.environ.get("TELEGRAM_DATA_ID", "").strip()


_HAD_EXECUTOR_TIMEOUT = False


def _mark_executor_timeout() -> None:
    global _HAD_EXECUTOR_TIMEOUT
    _HAD_EXECUTOR_TIMEOUT = True


def _has_reachable_web_port(ips: list[str], port: int, timeout: float = 1.8) -> bool:
    """Fast TCP reachability check on up to 2 IPs to avoid multi-IP urllib3 ConnectTimeout stalls."""
    for ip in ips[:2]:
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return True
        except Exception:
            continue
    return False


# ---------------------------------------------------------------- utilities

def now_utc() -> str:
    """Return current UTC timestamp string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def today_str() -> str:
    """Return current UTC date string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def sha(text: str) -> str:
    """Return short 16-char SHA-1 identifier."""
    return hashlib.sha1(text.encode("utf-8", "ignore")).hexdigest()[:16]


def is_private_ip(ip: str) -> bool:
    """Return True if IP is loopback, link-local, or RFC1918 private space."""
    return (
        ip.startswith("127.")
        or ip.startswith("10.")
        or ip.startswith("192.168.")
        or ip.startswith("169.254.")
        or ip.startswith("0.")
        or bool(re.match(r"^172\.(1[6-9]|2\d|3[01])\.", ip))
        or ip in ("::1",)
    )


PRIVATE_HOSTNAMES = ("localhost", ".internal", ".local", ".corp", ".home", ".lan")

INTERESTING_RE = re.compile(
    r"(dev|stg|stag|test|uat|qa|beta|sandbox|api|admin|internal|intra|corp|vpn|"
    r"git|jenkins|jira|conflu|grafana|kibana|elastic|kafka|zipkin|graf|"
    r"panel|portal|cms|app\.|web\.|new|v[0-9]|auth|sso|login|account|pay|"
    r"partner|b2b|backstage|console|manage|dash|report|data|preprod|pre)",
    re.IGNORECASE,
)

LOGIN_PATH_RE = re.compile(
    r"(/login|/signin|/auth/login|/sso|oauth2?/authorize|oktapreview|auth0\.com|wp-login)",
    re.IGNORECASE,
)

SCRIPT_TAG_RE = re.compile(
    r'(?:src|href)=["\']([^"\']+\.m?js(?:\?[^"\']*)?)["\']',
    re.IGNORECASE,
)


def _subdomain_prefix(host: str, policy: ProgramPolicy | None = None) -> str:
    """Return only the subdomain prefix before the matched root domain."""
    h = host.lower().strip(".")
    if policy:
        for rule in policy.includes:
            base = rule[2:] if rule.startswith("*.") else rule
            if h.endswith("." + base):
                return h[: -(len(base) + 1)]
            if h == base:
                return ""
    parts = h.split(".")
    return ".".join(parts[:-2]) if len(parts) > 2 else h


def is_interesting_host(host: str, policy: ProgramPolicy | None = None) -> bool:
    """Return True when subdomain prefix matches high-value environment/app keywords."""
    prefix = _subdomain_prefix(host, policy)
    return bool(prefix and INTERESTING_RE.search(prefix))


def prioritize_hosts(names, policy: ProgramPolicy | None = None) -> list[str]:
    """Order hosts: interesting keywords > normal alphanumeric > numeric."""
    unique = sorted(set(names))
    interesting, normal, numeric = [], [], []
    for n in unique:
        label = n.split(".")[0]
        if re.fullmatch(r"\d+(\.\d+)*", label):
            numeric.append(n)
        elif is_interesting_host(n, policy):
            interesting.append(n)
        else:
            normal.append(n)
    random.shuffle(interesting)
    random.shuffle(normal)
    return interesting + normal + numeric


def _format_resp_evidence(resp, body_excerpt: str, max_headers: int = 8) -> str:
    """Format HTTP status, key headers (with safe cookie value redaction), and body excerpt."""
    hdr_lines = [f"HTTP/1.1 {resp.status_code}"]
    important = (
        "content-type",
        "server",
        "location",
        "vary",
        "set-cookie",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "access-control-allow-headers",
        "x-powered-by",
        "content-length",
    )
    count = 0
    for k, v in resp.headers.items():
        kl = k.lower()
        if kl in important or count < max_headers:
            val_str = str(v)
            if kl == "set-cookie":
                val_str = re.sub(r"=([^;,\s]{10,})", lambda m: "=" + redact(m.group(1), 3), val_str)
            hdr_lines.append(f"{k}: {val_str[:220]}")
            count += 1
    excerpt = body_excerpt.strip()[:900]
    return "\n".join(hdr_lines) + ("\n\n" + excerpt if excerpt else "")


# ------------------------------------------------------------- rate limiter

class RateLimiter:
    """Global concurrency, per-host inter-request delay, and per-host request cap."""

    def __init__(self):
        self.sem = threading.Semaphore(MAX_CONC)
        self.lock = threading.Lock()
        self.host_last: dict[str, float] = {}
        self.host_hits: dict[str, int] = {}
        self.hits_lock = threading.Lock()

    def acquire(self, host: str) -> None:
        self.sem.acquire()
        with self.lock:
            now = time.monotonic()
            ready_at = max(now, self.host_last.get(host, 0.0) + REQ_DELAY)
            wait = ready_at - now
            self.host_last[host] = ready_at
        if wait > 0:
            time.sleep(wait)
        with self.hits_lock:
            self.host_hits[host] = self.host_hits.get(host, 0) + 1

    def release(self) -> None:
        self.sem.release()

    def host_exhausted(self, host: str) -> bool:
        with self.hits_lock:
            return self.host_hits.get(host, 0) >= PER_HOST_CAP

    def reset_hosts(self) -> None:
        with self.hits_lock:
            self.host_hits.clear()
        with self.lock:
            self.host_last.clear()


LIMITER = RateLimiter()


def http_get(
    url: str,
    allow_redirects: bool = False,
    extra_headers: dict | None = None,
    max_bytes: int = 400_000,
    method: str = "GET",
    body: str | None = None,
):
    """Execute rate-limited HTTP request and read up to max_bytes."""
    host = urlparse(url).netloc.split("@")[-1].split(":")[0].lower()
    if LIMITER.host_exhausted(host):
        return None, "host-cap"
    LIMITER.acquire(host)
    try:
        headers = {"User-Agent": UA, "Accept": "*/*"}
        if EXTRA_HEADERS:
            headers.update(EXTRA_HEADERS)
        if extra_headers:
            headers.update(extra_headers)
        r = requests.request(
            method,
            url,
            headers=headers,
            timeout=(CONNECT_TIMEOUT, HTTP_TIMEOUT),
            allow_redirects=allow_redirects,
            stream=True,
            data=body,
        )
        chunk = b""
        t0 = time.monotonic()
        is_sse = "text/event-stream" in (r.headers.get("Content-Type") or "").lower()
        read_chunk_sz = 256 if is_sse else 65536
        try:
            for part in r.iter_content(chunk_size=read_chunk_sz):
                chunk += part
                if is_sse and (b"\n\n" in chunk or len(chunk) >= 1024):
                    break
                if len(chunk) >= max_bytes or (time.monotonic() - t0 > HTTP_TIMEOUT + 4):
                    break
        except requests.exceptions.ReadTimeout:
            if not chunk:
                raise
        finally:
            try:
                r.close()
            except Exception:
                pass
        r._nova_body = chunk
        return r, None
    except requests.exceptions.SSLError:
        return None, "ssl"
    except requests.exceptions.ConnectTimeout:
        return None, "timeout"
    except requests.exceptions.ConnectionError:
        return None, "conn"
    except Exception as e:
        return None, f"err:{type(e).__name__}"
    finally:
        LIMITER.release()


# ------------------------------------------------------------------- DNS

DOH_ENDPOINTS = (
    ("Cloudflare", "https://1.1.1.1/dns-query"),
    ("Google", "https://dns.google/resolve"),
)


def dns_lookup(host: str, resolver_url: str = "https://1.1.1.1/dns-query") -> tuple[list[str], list[str]]:
    """Resolve (cnames, ips) via DoH while ignoring transient SERVFAIL responses."""
    try:
        r = requests.get(
            resolver_url,
            params={"name": host, "type": "A"},
            headers={"accept": "application/dns-json"},
            timeout=8,
        )
        payload = r.json()
        status = payload.get("Status", 0)
        # Status 2 (SERVFAIL) or 5 (REFUSED) indicates a transient DNS error, not NXDOMAIN.
        if status in (2, 5):
            return [], ["servfail-guard"]
        ans = payload.get("Answer") or []
        cns = [a["data"].rstrip(".").lower() for a in ans if a.get("type") == 5]
        ips = [a["data"] for a in ans if a.get("type") == 1]
        return cns, ips
    except Exception:
        pass
    cname, _ = resolve_cname(host)
    ips = resolve_a(host)
    return ([cname] if cname else []), ips


DOH_RTYPE_CODES = {"A": 1, "NS": 2, "CNAME": 5, "TXT": 16}
CLAIMABLE_NS_SUFFIXES = (
    "awsdns-",
    "azure-dns.",
    "digitalocean.com",
    "nsone.net",
    "dnsmadeeasy.com",
    "linode.com",
    "vultr.com",
    "he.net",
)


def dns_lookup_record(
    host: str, rtype: str = "A", resolver_url: str = "https://1.1.1.1/dns-query"
) -> tuple[list[str], int]:
    """Query DoH JSON for a specific RR type and return (answers, status_code)."""
    rtype_u = rtype.upper()
    code = DOH_RTYPE_CODES.get(rtype_u, 1)
    try:
        r = requests.get(
            resolver_url,
            params={"name": host, "type": rtype_u},
            headers={"accept": "application/dns-json"},
            timeout=8,
        )
        payload = r.json()
        status = int(payload.get("Status", 0))
        ans = payload.get("Answer") or []
        vals = [a["data"].rstrip(".").lower() for a in ans if a.get("type") == code and a.get("data")]
        return vals, status
    except Exception:
        return [], -1


def resolve_a(host: str) -> list[str]:
    """Resolve IPv4 addresses via socket.getaddrinfo."""
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET)
        return sorted({i[4][0] for i in infos})
    except Exception:
        return []


def resolve_cname(host: str) -> tuple[str | None, bool]:
    """Resolve CNAME via nslookup fallback."""
    try:
        out = subprocess.run(
            ["nslookup", "-type=CNAME", host],
            capture_output=True,
            text=True,
            timeout=8,
        ).stdout
    except Exception:
        return None, False
    out_l = out.lower()
    if "nxdomain" in out_l or "can't find" in out_l or "no servers could be reached" in out_l:
        return None, True
    m = re.search(r"canonical name\s*=\s*([A-Za-z0-9._-]+)", out)
    if not m:
        m = re.search(r"aliase\s*=\s*([A-Za-z0-9._-]+)", out)
    return (m.group(1).rstrip(".").lower() if m else None), False


# ------------------------------------------------------ passive discovery

def src_crt_sh(domain: str, out: set[str]) -> bool:
    """Query crt.sh Certificate Transparency logs."""
    url = "https://crt.sh/?q=%25." + domain + "&output=json"
    for attempt in range(2):
        try:
            r = requests.get(url, timeout=20, headers={"User-Agent": UA})
            if r.status_code == 200:
                for entry in r.json():
                    for name in str(entry.get("name_value", "")).split("\n"):
                        name = name.strip().lstrip("*.").lower().strip(".")
                        if name and " " not in name and "/" not in name:
                            out.add(name)
                return True
            time.sleep(2)
        except Exception:
            time.sleep(2)
    return False


def src_subdomain_center(domain: str, out: set[str]) -> bool:
    """Query subdomain.center passive API."""
    try:
        r = requests.get(
            "https://api.subdomain.center/?domain=" + domain,
            timeout=25,
            headers={"User-Agent": UA},
        )
        if r.status_code == 200:
            data = r.json()
            if isinstance(data, list):
                for n in data:
                    n = str(n).strip().lstrip("*.").lower()
                    if n and "/" not in n:
                        out.add(n)
            return True
    except Exception:
        pass
    return False


def src_otx(domain: str, out: set[str]) -> bool:
    """Query AlienVault OTX passive DNS."""
    try:
        r = requests.get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            timeout=25,
            headers={"User-Agent": UA},
        )
        if r.status_code == 200:
            for rec in r.json().get("passive_dns", []):
                n = str(rec.get("hostname", "")).strip().lstrip("*.").lower()
                if n:
                    out.add(n)
            return True
    except Exception:
        pass
    return False


def src_urlscan(domain: str, out: set[str]) -> bool:
    """Query urlscan.io public domain search index for in-scope hostnames."""
    dom = domain.lower().strip(".")
    try:
        r = requests.get(
            f"https://urlscan.io/api/v1/search/?q=domain:{dom}&size=1000",
            timeout=20,
            headers={"User-Agent": UA},
        )
        if r.status_code == 200:
            for rec in (r.json() or {}).get("results", []):
                for key in ("page", "task"):
                    sub_obj = rec.get(key) or {}
                    h = str(sub_obj.get("domain") or "").strip().lstrip("*.").lower().strip(".")
                    if h and (h == dom or h.endswith("." + dom)):
                        out.add(h)
            return True
    except Exception:
        pass
    return False


def src_hackertarget(domain: str, out: set[str]) -> bool:
    """Query HackerTarget hostsearch API for passive hostnames."""
    dom = domain.lower().strip(".")
    try:
        r = requests.get(
            f"https://api.hackertarget.com/hostsearch/?q={dom}",
            timeout=20,
            headers={"User-Agent": UA},
        )
        if r.status_code == 200 and r.text:
            low = r.text.strip().lower()
            if low.startswith(("error", "api count")):
                return False
            for line in r.text.splitlines():
                host_part = line.split(",", 1)[0].strip().lstrip("*.").lower().strip(".")
                if host_part and (host_part == dom or host_part.endswith("." + dom)):
                    out.add(host_part)
            return True
    except Exception:
        pass
    return False


PASSIVE_SOURCES = [src_crt_sh, src_subdomain_center, src_otx, src_urlscan, src_hackertarget]


# ------------------------------------------------------------- program I/O

def list_programs() -> list[str]:
    """Return all configured program stems excluding test and underscore-prefixed meta files."""
    return sorted(
        p.stem
        for p in TARGETS_DIR.glob("*.txt")
        if p.stem != "test_target" and not p.stem.startswith("_")
    )


def _read_lines_set(path: Path) -> set[str]:
    if not path.exists():
        return set()
    return {
        line.strip().lower()
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()
        if line.strip()
    }


def _write_sorted_lines(path: Path, items: set[str] | list[str]) -> None:
    STATE_DIR.mkdir(exist_ok=True)
    clean = sorted({x.strip().lower() for x in items if x.strip()})
    path.write_text(("\n".join(clean) + "\n") if clean else "", encoding="utf-8")


def load_state(program: str) -> set[str]:
    return _read_lines_set(STATE_DIR / f"{program}.subs.txt")


def save_state(program: str, subs: set[str]) -> None:
    _write_sorted_lines(STATE_DIR / f"{program}.subs.txt", subs)


def load_queue(program: str) -> set[str]:
    return _read_lines_set(STATE_DIR / f"{program}.queue.txt")


def save_queue(program: str, pending: list[str] | set[str]) -> None:
    _write_sorted_lines(STATE_DIR / f"{program}.queue.txt", pending)


def load_hosts_state(program: str) -> dict:
    """Load tracked live host snapshots."""
    path = STATE_DIR / f"{program}.hosts.json"
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_hosts_state(program: str, hosts: dict) -> None:
    """Persist bounded tracked host snapshots while preserving meta keys."""
    STATE_DIR.mkdir(exist_ok=True)
    meta = {k: v for k, v in hosts.items() if k.startswith("_")}
    host_items = [
        (k, v)
        for k, v in hosts.items()
        if not k.startswith("_") and isinstance(v, dict)
    ]
    if len(host_items) > MAX_TRACKED_HOSTS:
        host_items = sorted(
            host_items,
            key=lambda kv: (
                0 if kv[1].get("interesting") else 1,
                0 if kv[1].get("http_status") == 200 else 1,
                kv[1].get("last_checked", ""),
            ),
        )[:MAX_TRACKED_HOSTS]
    merged = {**meta, **dict(host_items)}
    path = STATE_DIR / f"{program}.hosts.json"
    path.write_text(json.dumps(merged, ensure_ascii=False, indent=1), encoding="utf-8")


def load_findings_index(program: str) -> set[str]:
    f = STATE_DIR / f"{program}.findings.txt"
    if f.exists():
        return {
            line.strip()
            for line in f.read_text(encoding="utf-8", errors="ignore").splitlines()
            if line.strip()
        }
    return set()


def append_finding_index(program: str, h: str) -> None:
    STATE_DIR.mkdir(exist_ok=True)
    with open(STATE_DIR / f"{program}.findings.txt", "a", encoding="utf-8") as f:
        f.write(h + "\n")


def _finding_dedupe_key(f: dict) -> str:
    ftype = f.get("type", "")
    url = f.get("url", "")
    if ftype == "js-diff":
        delta = ",".join(f.get("added_routes", [])[:5] + f.get("added_ops", [])[:5])
        return sha(f"{ftype}|{f.get('canonical_key', url)}|{delta}")
    if ftype == "js-secret":
        return sha(f"{ftype}|{canonical_js_key(url)}|{f.get('evidence', '')}")
    if ftype == "code-audit":
        return sha(f"{ftype}|{url}|{f.get('file_path', '')}")
    if ftype == "code-secret":
        return sha(f"{ftype}|{url}|{f.get('file_path', '')}|{f.get('evidence', '')}")
    if ftype == "host-change":
        return sha(f"{ftype}|{url}|{f.get('transition', '')}")
    return sha(f"{ftype}|{url}")


def _persist_findings(program: str, findings: list[dict], rebuild: bool = False) -> int:
    """
    Run each candidate through the AI Validation Gate, drop false positives,
    and persist both JSON metadata and ready-to-submit REPORT-*.md files.
    """
    index = load_findings_index(program)
    saved = 0
    rejected = 0
    per_type_saved: dict[str, int] = {}
    day_dir = FINDINGS_DIR / today_str() / program
    day_dir.mkdir(parents=True, exist_ok=True)

    for f in findings:
        ftype = f.get("type", "")
        if ftype == "dangling-cname":
            continue
        h = _finding_dedupe_key(f)
        if not rebuild and h in index:
            continue
        # Prevent sibling CDN/cluster subdomains from flooding >3 identical-category reports in one run.
        if per_type_saved.get(ftype, 0) >= 3:
            append_finding_index(program, h)
            index.add(h)
            continue

        f["program"] = program
        f["first_seen"] = now_utc()

        draft = validate_and_draft_report(f)
        if h not in index:
            append_finding_index(program, h)
            index.add(h)

        if draft is None:
            rejected += 1
            reason = f.get("_rejection_reason", "false positive")
            print(f"  [AI-REJECT] {h} {f.get('type')} dropped ({reason[:80]})")
            continue

        f["report_title"] = draft.get("title", "")
        sev_norm = str(draft.get("severity", f.get("severity_hint", "medium"))).lower()
        if sev_norm not in ALLOWED_REPORT_SEVERITIES:
            rejected += 1
            print(f"  [AI-REJECT] {h} {f.get('type')} dropped (severity '{sev_norm}' < medium)")
            continue
        f["severity_hint"] = sev_norm
        f["ai_score"] = draft.get("confidence_score", 80)
        report_name = f"REPORT-{program}-{f['type']}-{h}.md"
        f["report_file"] = report_name

        report_md = render_markdown_report(f, draft)
        (day_dir / report_name).write_text(report_md, encoding="utf-8")
        with open(day_dir / f"{f['type']}-{h}.json", "w", encoding="utf-8") as fh:
            json.dump(f, fh, ensure_ascii=False, indent=2)
        saved += 1
        per_type_saved[ftype] = per_type_saved.get(ftype, 0) + 1
        print(
            f"  [VALIDATED-LEAD] {h} {f['type']} "
            f"[{f['severity_hint'].upper()} | AI:{f['ai_score']}/100] -> {report_name}"
        )
    if rejected:
        print(f"    (AI Gatekeeper membuang {rejected} false positive)")
    return saved


# ------------------------------------------------------------------ monitor

def _query_root_roots(policy: ProgramPolicy) -> list[str]:
    return sorted({r.lstrip("*.") for r in policy.includes} | set(policy.exact_includes))


def cmd_monitor(args) -> None:
    """Passive discovery + scope/exclusion filtering + lossless probe queue."""
    program = args.program
    policy = load_program_policy(program, TARGETS_DIR)
    if not policy.has_targets:
        print(f"[!] targets/{program}.txt kosong/tidak ada. Lewati.")
        return

    known = load_state(program)
    old_queue = {h for h in load_queue(program) if policy.in_scope(h)}
    hosts_state = load_hosts_state(program)
    discovered: set[str] = set()
    today = today_str()
    scope_sig = sha("|".join(sorted(set(policy.includes) | set(policy.exact_includes))))
    prev_scope_hash = str(hosts_state.get("_last_scope_hash") or "")
    scope_changed = bool(prev_scope_hash and prev_scope_hash != scope_sig)

    for exact in sorted(policy.exact_includes):
        if policy.in_scope(exact) and exact not in known:
            discovered.add(exact)

    for inc in policy.includes:
        if not inc.startswith("*.") and len(inc.split(".")) >= 3 and policy.in_scope(inc) and inc not in known:
            discovered.add(inc)

    passive_roots = [r.lstrip("*.") for r in policy.includes]

    last_passive_ts = int(hosts_state.get("_last_passive_ts") or 0)
    passive_stale = (
        hosts_state.get("_last_passive_date") != today
        or (last_passive_ts > 0 and (time.time() - last_passive_ts) >= PASSIVE_TTL_HOURS * 3600)
    )
    run_passive = (
        bool(PASSIVE_SOURCES)
        and bool(passive_roots)
        and ((len(old_queue) < MAX_NEW_PROBE and passive_stale) or scope_changed)
    )
    if run_passive:
        if scope_changed:
            print(f"[*] {program}: scope baru terdeteksi -> refresh passive discovery segera.")
        budget = int(os.environ.get("NOVA_MONITOR_BUDGET", "75"))
        start = time.monotonic()
        tasks = [(root, src) for root in passive_roots for src in PASSIVE_SOURCES]
        holders = []
        skipped = 0

        print(
            f"[*] {program}: passive discovery {len(passive_roots)} root x {len(PASSIVE_SOURCES)} sumber (budget {budget}s)..."
        )
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=6)
        futs = {}
        try:
            for root, src in tasks:
                if time.monotonic() - start > budget:
                    skipped = len(tasks) - len(futs)
                    break
                holder: set[str] = set()
                holders.append((root, src.__name__, holder))
                futs[ex.submit(src, root, holder)] = None
            rem_wait = max(5.0, budget - (time.monotonic() - start))
            try:
                for fut in concurrent.futures.as_completed(futs, timeout=rem_wait):
                    try:
                        fut.result()
                    except Exception:
                        pass
            except concurrent.futures.TimeoutError:
                _mark_executor_timeout()
                skipped += sum(1 for f in futs if not f.done())
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

        if skipped:
            print(f"    [!] budget habis: {skipped} kombinasi root-sumber dilewati")

        for _, _, holder in holders:
            good = {n for n in holder if policy.in_scope(n)}
            discovered |= good

        hosts_state["_last_passive_date"] = today
        hosts_state["_last_passive_ts"] = int(time.time())
        hosts_state["_last_scope_hash"] = scope_sig
        save_hosts_state(program, hosts_state)
    else:
        if hosts_state.get("_last_scope_hash") != scope_sig:
            hosts_state["_last_scope_hash"] = scope_sig
            save_hosts_state(program, hosts_state)
        if not passive_roots and policy.exact_includes:
            print(
                f"[*] {program}: exact-scope mode ({len(policy.exact_includes)} host eksplisit) -> lewati passive discovery."
            )
        else:
            print(
                f"[*] {program}: passive cache aktif ({len(old_queue)} antrean siap, {len(known)} known) -> lanjut kuras batch."
            )

    if args.merge_file and Path(args.merge_file).exists():
        for line in Path(args.merge_file).read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip().lstrip("*.").lower()
            if line and policy.in_scope(line):
                discovered.add(line)
        print(f"    + digabung dari {args.merge_file}")

    new = {h for h in (discovered - known) if policy.in_scope(h)}
    all_known = known | new
    save_state(program, all_known)

    # Rolling Backlog Seeder: progressively drain all legacy/unprobed subs across runs without looping dead hosts.
    if len(old_queue) < MAX_NEW_PROBE and all_known:
        probed_hosts = {k for k in hosts_state if not k.startswith("_")}
        ordered_known = prioritize_hosts({h for h in all_known if policy.in_scope(h)}, policy=policy)
        if "_seed_offset" in hosts_state:
            seed_off = int(hosts_state.get("_seed_offset") or 0)
        elif hosts_state.get("_seeded"):
            seed_off = min(SEED_CAP, len(ordered_known))
        else:
            seed_off = 0
        if seed_off < len(ordered_known):
            seeded: set[str] = set()
            idx = seed_off
            while idx < len(ordered_known) and len(seeded) < SEED_CAP:
                cand = ordered_known[idx]
                idx += 1
                if cand not in probed_hosts and cand not in old_queue and cand not in new:
                    seeded.add(cand)
            hosts_state["_seeded"] = True
            hosts_state["_seed_offset"] = idx
            save_hosts_state(program, hosts_state)
            if seeded:
                old_queue |= seeded
                print(
                    f"    [+] Rolling backlog seeder: membangunkan {len(seeded)} subdomain "
                    f"(cursor {seed_off}->{idx}/{len(ordered_known)})"
                )

    pending = prioritize_hosts(old_queue | new, policy=policy)
    batch = pending[:MAX_NEW_PROBE]
    remaining = pending[MAX_NEW_PROBE:]
    save_queue(program, remaining)

    out_dir = DATA_DIR / program
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "new.txt").write_text(("\n".join(sorted(new)) + "\n") if new else "", encoding="utf-8")
    (out_dir / "probe_batch.txt").write_text(
        ("\n".join(batch) + "\n") if batch else "", encoding="utf-8"
    )
    print(
        f"[=] {program}: total {len(discovered)} | known {len(known)} | BARU {len(new)} | "
        f"batch {len(batch)} | antrean sisa {len(remaining)}"
    )


_EXTERNAL_SCRIPT_SAFE_CDNS = (
    "googleapis.com", "gstatic.com", "googletagmanager.com", "google-analytics.com",
    "googlesyndication.com", "googleadservices.com", "google.com", "doubleclick.net",
    "cloudflare.com", "cloudflareinsights.com", "jsdelivr.net", "unpkg.com",
    "facebook.net", "facebook.com", "fbcdn.net", "twitter.com", "twimg.com",
    "tiktok.com", "linkedin.com", "licdn.com", "youtube.com", "ytimg.com",
    "vimeo.com", "vimeocdn.com", "stripe.com", "paypal.com", "paypalobjects.com",
    "sentry.io", "sentry-cdn.com", "datadoghq-browser-agent.com", "datadoghq.com",
    "intercom.io", "intercomcdn.com", "zendesk.com", "zdassets.com",
    "onetrust.com", "cookielaw.org", "cookiebot.com", "hcaptcha.com", "recaptcha.net",
    "clarity.ms", "hotjar.com", "segment.com", "amplitude.com", "mixpanel.com",
    "hubspot.com", "hs-scripts.com", "hsforms.net", "hs-analytics.net",
    "shopify.com", "shopifycdn.com", "akamaihd.net", "akamaized.net", "cloudfront.net",
    "fastly.net", "azureedge.net", "wp.com", "gravatar.com", "typekit.net",
    "fontawesome.com", "jquery.com", "bootstrapcdn.com", "newrelic.com", "nr-data.net",
    "optimizely.com", "launchdarkly.com", "fullstory.com", "logrocket.io",
    "braze.com", "appsflyer.com", "branch.io", "bing.com", "redditstatic.com",
    "snapchat.com", "pinterest.com", "pinimg.com", "apple.com", "apple-cdn.com",
    "microsoft.com", "msecnd.net", "qualtrics.com", "trustpilot.com",
)
_REGISTERABLE_SINGLE_TLDS = {
    "com", "net", "org", "io", "co", "dev", "app", "ai", "xyz", "me",
    "tv", "cc", "gg", "cloud", "tech", "site", "online", "info", "biz",
}


def _is_safe_external_cdn(ext_host: str) -> bool:
    h = ext_host.lower().strip(".")
    return any(h == cdn or h.endswith("." + cdn) for cdn in _EXTERNAL_SCRIPT_SAFE_CDNS)


def _registrable_root_domain(host: str) -> str | None:
    """Return a clean two-label registrable root for standard single-label public TLDs."""
    parts = [p for p in host.lower().strip(".").split(".") if p]
    if len(parts) < 2:
        return None
    tld = parts[-1]
    if tld not in _REGISTERABLE_SINGLE_TLDS:
        return None
    sld = parts[-2]
    if len(sld) < 3 or sld in ("co", "com", "net", "org", "gov", "edu", "ac"):
        return None
    return f"{sld}.{tld}"


def verify_external_scripts(
    page_url: str,
    ext_scripts: list[str],
    policy: ProgramPolicy,
    deadline: float | None = None,
) -> list[dict]:
    """
    Strictly passive/read-only check for hijackable third-party <script src> imports on an in-scope page:
    (1) unclaimed S3/DO Spaces NoSuchBucket, (2) dual-DoH dangling claimable CNAME,
    (3) expired/unregistered external domain (dual-DoH NXDOMAIN on A + NS + SOA).
    """
    if not ext_scripts:
        return []
    findings: list[dict] = []
    parsed_page = urlparse(page_url)
    seen_hosts: set[str] = set()

    for s_url in ext_scripts[:6]:
        if deadline and time.monotonic() > deadline:
            break
        p_ext = urlparse(s_url)
        ext_host = (p_ext.hostname or "").lower().strip(".")
        if not ext_host or ext_host in seen_hosts or policy.in_scope(ext_host) or _is_safe_external_cdn(ext_host):
            continue
        seen_hosts.add(ext_host)

        # 1. Check unclaimed S3 / DigitalOcean Spaces bucket referenced directly in <script src>
        if any(m in ext_host for m in (".s3.", ".s3-", ".s3.amazonaws.com", ".digitaloceanspaces.com")):
            r, _ = http_get(f"https://{ext_host}/", max_bytes=12_000)
            if r is not None:
                b = getattr(r, "_nova_body", b"").decode("utf-8", "ignore")
                if "<Code>NoSuchBucket</Code>" in b:
                    findings.append(
                        {
                            "type": "supply-chain-script",
                            "url": page_url,
                            "host": parsed_page.netloc.lower(),
                            "severity_hint": "critical",
                            "confidence": "strong",
                            "evidence": f"In-scope page loads <script src='{s_url}'> from unclaimed bucket ({ext_host} -> NoSuchBucket)",
                            "request_evidence": f"GET {parsed_page.path or '/'} HTTP/1.1\nHost: {parsed_page.netloc}\n\nGET / HTTP/1.1\nHost: {ext_host}",
                            "response_evidence": _format_resp_evidence(r, b[:600]),
                            "next": "Verifikasi tag <script src> pada HTML halaman target & cek kebijakan program sebelum melaporkan.",
                        }
                    )
                    continue

        # 2. Check dangling claimable CNAME on external script host (dual-DoH)
        cns_cf, ips_cf = dns_lookup(ext_host, DOH_ENDPOINTS[0][1])
        if cns_cf:
            cname = cns_cf[-1].lower().strip(".")
            claimable = any(cname.endswith(sfx) or sfx in cname for sfx in HIGH_CLAIMABLE_SUFFIXES)
            if (
                claimable
                and cname not in SERVICE_APEXES
                and not cname.endswith(".map.fastly.net")
                and not AZURE_REGIONAL_HASH_RE.search(cname)
                and not FRESHDESK_LB_RE.search(cname)
            ):
                _, c_ips_cf = dns_lookup(cname, DOH_ENDPOINTS[0][1])
                if not c_ips_cf:
                    cns_gg, _ = dns_lookup(ext_host, DOH_ENDPOINTS[1][1])
                    _, c_ips_gg = dns_lookup(cname, DOH_ENDPOINTS[1][1])
                    if not c_ips_gg and (not cns_gg or cns_gg[-1] == cname):
                        if any(cname.endswith(s) for s in _AZURE_LOCK_SUFFIXES) and _has_azure_asuid_lock(ext_host):
                            continue
                        findings.append(
                            {
                                "type": "supply-chain-script",
                                "url": page_url,
                                "host": parsed_page.netloc.lower(),
                                "severity_hint": "high",
                                "confidence": "strong",
                                "evidence": f"In-scope page loads <script src='{s_url}'> whose host has dangling CNAME -> {cname} (dual-DoH NXDOMAIN)",
                                "request_evidence": f"GET {parsed_page.path or '/'} HTTP/1.1\nHost: {parsed_page.netloc}\n$ dig {ext_host} CNAME +short",
                                "response_evidence": (
                                    f"Script tag: {s_url}\n"
                                    f"Cloudflare DoH (1.1.1.1): {ext_host} CNAME -> {cname} | A = NXDOMAIN\n"
                                    f"Google DoH (8.8.8.8):     {ext_host} CNAME -> {cname} | A = NXDOMAIN"
                                ),
                                "next": "Konfirmasi tag <script src> aktif di browser incognito lalu laporkan risiko supply-chain XSS.",
                            }
                        )
                        continue

        # 3. Check expired/unregistered registrable root domain (dual-DoH NXDOMAIN across A, NS, and SOA)
        if not ips_cf and not cns_cf:
            root_dom = _registrable_root_domain(ext_host)
            if not root_dom:
                continue
            a_cf, st_a_cf = dns_lookup_record(root_dom, "A", DOH_ENDPOINTS[0][1])
            ns_cf, st_ns_cf = dns_lookup_record(root_dom, "NS", DOH_ENDPOINTS[0][1])
            soa_cf, st_soa_cf = dns_lookup_record(root_dom, "SOA", DOH_ENDPOINTS[0][1])
            if st_a_cf == 3 and st_ns_cf == 3 and st_soa_cf == 3 and not (a_cf or ns_cf or soa_cf):
                a_gg, st_a_gg = dns_lookup_record(root_dom, "A", DOH_ENDPOINTS[1][1])
                ns_gg, st_ns_gg = dns_lookup_record(root_dom, "NS", DOH_ENDPOINTS[1][1])
                soa_gg, st_soa_gg = dns_lookup_record(root_dom, "SOA", DOH_ENDPOINTS[1][1])
                if st_a_gg == 3 and st_ns_gg == 3 and st_soa_gg == 3 and not (a_gg or ns_gg or soa_gg):
                    findings.append(
                        {
                            "type": "supply-chain-script",
                            "url": page_url,
                            "host": parsed_page.netloc.lower(),
                            "severity_hint": "critical",
                            "confidence": "strong",
                            "evidence": f"In-scope page loads <script src='{s_url}'> from unregistered/expired domain '{root_dom}' (dual-DoH NXDOMAIN on A/NS/SOA)",
                            "request_evidence": f"GET {parsed_page.path or '/'} HTTP/1.1\nHost: {parsed_page.netloc}\n$ dig {root_dom} NS SOA",
                            "response_evidence": (
                                f"Loaded script tag: {s_url}\n"
                                f"Cloudflare DoH (1.1.1.1): {root_dom} A/NS/SOA = Status 3 (NXDOMAIN)\n"
                                f"Google DoH (8.8.8.8):     {root_dom} A/NS/SOA = Status 3 (NXDOMAIN)"
                            ),
                            "next": "Verifikasi status ketersediaan domain di WHOIS/registrar (jangan membeli domain tanpa izin program) lalu laporkan.",
                        }
                    )
    return findings


def verify_dependency_confusion(
    source_url: str,
    candidates: list[str],
    source_kind: str = "package.json",
    deadline: float | None = None,
) -> list[dict]:
    """Strictly read-only check against public npm registry for unclaimed unscoped internal package names."""
    if not candidates:
        return []
    findings: list[dict] = []
    parsed_src = urlparse(source_url)

    for pkg in candidates[:4]:
        if deadline and time.monotonic() > deadline:
            break
        reg_url = f"https://registry.npmjs.org/{pkg}"
        r, _ = http_get(reg_url, extra_headers={"Accept": "application/json"}, max_bytes=8000)
        if r is None or r.status_code != 404:
            continue
        body = getattr(r, "_nova_body", b"").decode("utf-8", "ignore")
        if "not found" not in body.lower():
            continue
        sr, _ = http_get(
            f"https://registry.npmjs.org/-/v1/search?text={pkg}&size=3",
            extra_headers={"Accept": "application/json"},
            max_bytes=12_000,
        )
        if sr is not None and sr.status_code == 200:
            try:
                objs = (json.loads(getattr(sr, "_nova_body", b"").decode("utf-8", "ignore")).get("objects") or [])
                if any((o.get("package") or {}).get("name", "").lower() == pkg.lower() for o in objs if isinstance(o, dict)):
                    continue
            except Exception:
                pass
        findings.append(
            {
                "type": "dependency-confusion",
                "url": source_url,
                "host": parsed_src.netloc.lower(),
                "severity_hint": "high",
                "confidence": "strong",
                "evidence": f"Unclaimed public npm package '{pkg}' referenced in exposed {source_kind} ({source_url}) -> registry.npmjs.org HTTP 404",
                "request_evidence": f"GET {parsed_src.path or '/'} HTTP/1.1\nHost: {parsed_src.netloc}\n\nGET /{pkg} HTTP/1.1\nHost: registry.npmjs.org",
                "response_evidence": f"Source ({source_kind}): references unscoped dependency '{pkg}'\n\n{_format_resp_evidence(r, body[:400])}",
                "next": "Verifikasi kebijakan Dependency Confusion program (jangan publish package tanpa izin eksplisit program) sebelum submit.",
            }
        )
        break
    return findings


def check_package_json_dependency_confusion(
    base_url: str,
    is_catchall: bool,
    program: str = "",
    policy: ProgramPolicy | None = None,
    deadline: float | None = None,
) -> list[dict]:
    """Read-only check for exposed /package.json referencing unclaimed unscoped npm dependencies."""
    if is_catchall or (deadline and time.monotonic() > deadline):
        return []
    pkg_url = base_url.rstrip("/") + "/package.json"
    r, _ = http_get(pkg_url, extra_headers={"Accept": "application/json"}, max_bytes=80_000)
    if r is None or r.status_code != 200:
        return []
    ct = (r.headers.get("Content-Type") or "").lower()
    body = getattr(r, "_nova_body", b"").decode("utf-8", "ignore").strip()
    if "html" in ct or not body.startswith("{") or ('"dependencies"' not in body and '"devDependencies"' not in body):
        return []
    rc, _ = http_get(
        f"{base_url.rstrip('/')}/nova-pkg-canary-{random.randint(10000, 99999)}.json",
        extra_headers={"Accept": "application/json"},
        max_bytes=8000,
    )
    if rc is not None and rc.status_code == 200:
        c_body = getattr(rc, "_nova_body", b"").decode("utf-8", "ignore").strip()
        if c_body.startswith("{") and abs(len(c_body) - len(body)) < 80:
            return []
    brand_tokens = _extract_brand_tokens(pkg_url, program=program, policy=policy)
    candidates = extract_npm_package_candidates(package_json_text=body, brand_tokens=brand_tokens)
    return verify_dependency_confusion(pkg_url, candidates, source_kind="package.json", deadline=deadline)


# ------------------------------------------------------------------- probe

def _same_logical_host(host_a: str, host_b: str) -> bool:
    """Return True if two hostnames are identical or differ only by www."""
    a = host_a.lower().strip(".").removeprefix("www.")
    b = host_b.lower().strip(".").removeprefix("www.")
    return a == b


def probe_host(host: str, policy: ProgramPolicy, deadline: float | None = None) -> dict | None:
    """
    Probe single host safely with smart same-host redirect following (up to 3 hops)
    so 301/302/308 redirects reach the actual HTML and JS bundles.
    """
    if deadline and time.monotonic() > deadline:
        return None
    if not policy.in_scope(host):
        return None
    if any(host.endswith(s) or s in host for s in PRIVATE_HOSTNAMES):
        return None

    ips = resolve_a(host)
    if not ips:
        return {"host": host, "status": "dead-dns", "url": None, "ips": []}
    if all(is_private_ip(ip) for ip in ips):
        return None

    result = {
        "host": host,
        "ips": ips,
        "status": None,
        "url": None,
        "http_status": None,
        "title": None,
        "server": None,
        "scripts": [],
        "external_scripts": [],
        "catchall": False,
        "body": "",
    }

    for scheme in ("https", "http"):
        if deadline and time.monotonic() > deadline:
            break
        if len(ips) >= 3:
            port = 443 if scheme == "https" else 80
            if not _has_reachable_web_port(ips, port):
                continue
        curr_url = f"{scheme}://{host}/"
        r = None
        err = None
        redirect_target = ""

        for _hop in range(4):
            r, err = http_get(curr_url)
            if r is None:
                break
            if r.status_code in (301, 302, 303, 307, 308):
                loc = r.headers.get("Location", "").strip()
                if not loc:
                    break
                next_url = urljoin(curr_url, loc)
                redirect_target = next_url[:200]
                next_host = urlparse(next_url).netloc.split("@")[-1].split(":")[0].lower()
                # Follow only same-host redirects that are not login walls
                if _same_logical_host(host, next_host) and not LOGIN_PATH_RE.search(next_url):
                    curr_url = next_url
                    continue
            break

        if r is not None:
            full_body = getattr(r, "_nova_body", b"")[:250_000].decode("utf-8", "ignore")
            body = full_body[:25_000]
            result["url"] = curr_url
            result["http_status"] = r.status_code
            result["server"] = r.headers.get("Server", "")
            result["body"] = body
            inline_state = extract_inline_state(full_body)
            if inline_state:
                result["inline_state"] = inline_state
            if redirect_target:
                result["redirect"] = redirect_target
            ct = r.headers.get("Content-Type", "")
            if "html" in ct.lower() or body.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
                m = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
                if m:
                    result["title"] = m.group(1).strip()[:120]
                script_base = curr_url
                bm = re.search(r"""<base[^>]+href=["']([^"'\s<>]+)["']""", body[:4000], re.IGNORECASE)
                if bm:
                    cand_base = urljoin(curr_url, bm.group(1).strip())
                    cand_host = urlparse(cand_base).netloc.split("@")[-1].split(":")[0].lower()
                    if not cand_host or _same_logical_host(host, cand_host):
                        script_base = cand_base
                for sm in SCRIPT_TAG_RE.finditer(body):
                    js_u = urljoin(script_base, sm.group(1))
                    if policy.in_scope(js_u):
                        if not is_vendor_js(js_u):
                            result["scripts"].append(js_u)
                    elif js_u.startswith(("http://", "https://")) and len(result["external_scripts"]) < 6:
                        ext_h = (urlparse(js_u).hostname or "").lower()
                        if ext_h and not _is_safe_external_cdn(ext_h) and js_u not in result["external_scripts"]:
                            result["external_scripts"].append(js_u)
                manifest_urls, _ = extract_manifest_and_chunk_urls(full_body, script_base)
                for mu in manifest_urls:
                    if policy.in_scope(mu) and not is_vendor_js(mu) and mu not in result["scripts"]:
                        result["scripts"].append(mu)
                if r.status_code == 200:
                    rr, _ = http_get(
                        f"{scheme}://{host}/nova-random-probe-{random.randint(1000,9999)}"
                    )
                    if rr is not None and rr.status_code == 200:
                        b2 = getattr(rr, "_nova_body", b"")[:2000].decode("utf-8", "ignore")
                        if abs(len(b2) - len(body[:2000])) < 80:
                            result["catchall"] = True
            return result
        if err in ("timeout", "ssl", "conn", "host-cap"):
            continue
        break

    result["status"] = "no-http"
    return result


def _merge_hosts_snapshot(
    hosts_state: dict, results: list[dict], policy: ProgramPolicy | None = None
) -> None:
    """Update persistent host snapshot with latest HTTP state."""
    stamp = now_utc()
    for res in results:
        if not res.get("url") or not res.get("http_status"):
            continue
        host = res["host"]
        prev = hosts_state.get(host)
        entry = {
            "url": res["url"],
            "http_status": res["http_status"],
            "title": res.get("title") or "",
            "redirect": res.get("redirect") or "",
            "scripts": sorted(set(res.get("scripts", [])))[:30],
            "catchall": bool(res.get("catchall", False)),
            "interesting": is_interesting_host(host, policy),
            "last_checked": stamp,
        }
        if isinstance(prev, dict):
            if prev.get("v42_audited"):
                entry["v42_audited"] = True
            if prev.get("v47_audited"):
                entry["v47_audited"] = True
            if prev.get("v50_audited"):
                entry["v50_audited"] = True
            if prev.get("v54_audited"):
                entry["v54_audited"] = True
        hosts_state[host] = entry


def cmd_probe(args) -> None:
    """Probe hosts in probe_batch.txt and record live snapshots."""
    program = args.program
    policy = load_program_policy(program, TARGETS_DIR)
    if not policy.has_targets:
        print(f"[!] targets/{program}.txt kosong. Lewati.")
        return

    batch_file = Path(args.batch_file) if args.batch_file else DATA_DIR / program / "probe_batch.txt"
    if not batch_file.exists():
        print(f"[!] {batch_file} tidak ada. Jalankan monitor dulu.")
        return

    hosts = [
        line.strip()
        for line in batch_file.read_text(encoding="utf-8", errors="ignore").splitlines()
        if line.strip() and policy.in_scope(line.strip())
    ]
    out_dir = DATA_DIR / program
    out_dir.mkdir(parents=True, exist_ok=True)
    if not hosts:
        print(f"[=] {program}: tidak ada host di batch utk diprobe.")
        (out_dir / "probe.jsonl").write_text("", encoding="utf-8")
        return

    print(f"[*] {program}: probing {len(hosts)} host (max {MAX_CONC} thread, budget {PROBE_BUDGET}s)...")
    LIMITER.reset_hosts()
    probe_deadline = time.monotonic() + PROBE_BUDGET
    results = []
    completed_hosts: set[str] = set()
    live = 0
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=MAX_CONC)
    try:
        futures = {ex.submit(probe_host, h, policy, probe_deadline): h for h in hosts}
        done = 0
        try:
            for fut in concurrent.futures.as_completed(
                futures, timeout=max(2.0, probe_deadline - time.monotonic())
            ):
                h = futures[fut]
                completed_hosts.add(h)
                done += 1
                try:
                    res = fut.result()
                except Exception:
                    continue
                if res:
                    results.append(res)
                    if res.get("http_status"):
                        live += 1
                if done % 50 == 0:
                    print(f"    ... {done}/{len(hosts)} (live: {live})")
        except concurrent.futures.TimeoutError:
            _mark_executor_timeout()
            unfinished = set(hosts) - completed_hosts
            if unfinished:
                if done == 0 and len(unfinished) <= 25:
                    print(
                        f"    [!] probe budget habis ({PROBE_BUDGET}s) dengan 0 host selesai: "
                        f"{len(unfinished)} host macet dilepas agar antrean tidak macet permanen"
                    )
                else:
                    save_queue(program, load_queue(program) | unfinished)
                    print(f"    [!] probe budget habis ({PROBE_BUDGET}s): {len(unfinished)} host dikembalikan ke antrean")
    finally:
        ex.shutdown(wait=False, cancel_futures=True)

    with open(out_dir / "probe.jsonl", "w", encoding="utf-8") as f:
        for res in results:
            f.write(json.dumps(res, ensure_ascii=False) + "\n")
    with open(out_dir / "live.txt", "w", encoding="utf-8") as f:
        for res in results:
            if res.get("url"):
                f.write(res["url"] + "\n")

    hosts_state = load_hosts_state(program)
    live_hot_hosts: list[str] = []
    for res in results:
        h = res.get("host", "")
        st = res.get("http_status")
        url_val = res.get("url")
        if (
            h
            and url_val
            and h not in hosts_state
            and st in (200, 301, 302, 307, 308, 401, 403)
            and not res.get("catchall")
            and is_interesting_host(h, policy)
        ):
            title_clean = " ".join((res.get("title") or "").split())[:50]
            label = f"{url_val} [{st} | {title_clean}]" if title_clean else f"{url_val} [{st}]"
            if label not in live_hot_hosts:
                live_hot_hosts.append(label)
    if live_hot_hosts:
        _record_hot_surface(program, new_hosts=live_hot_hosts)
    _merge_hosts_snapshot(hosts_state, results, policy=policy)
    save_hosts_state(program, hosts_state)
    print(f"[=] {program}: probe selesai. live={live}/{len(hosts)} | tracked={len(hosts_state)}")


# ------------------------------------------------------------------ verify

ENV_KEY_RE = re.compile(
    r"^\s*([A-Z0-9_]*(?:SECRET|TOKEN|KEY|PASS|AWS|SMTP|MAIL|DB|DATABASE|API|CRED)[A-Z0-9_]*)\s*[=:]\s*(.{8,})\s*$",
    re.IGNORECASE | re.MULTILINE,
)
ENV_PLACEHOLDERS = {
    "", "changeme", "change-me", "password", "your-password", "your_password_here",
    "null", "none", "true", "false", "0", "1", "xxx", "test", "example", "secret",
    "${var}", "%s", "********", "xxx-xxx-xxx",
}


def _env_secret(body: str):
    """Return (bool, evidence) requiring >=1 non-placeholder secret value."""
    if body.lstrip()[:1] == "<":
        return False, None
    hits = []
    for m in ENV_KEY_RE.finditer(body):
        key, val = m.group(1), m.group(2).strip().strip('"').strip("'")
        if val.lower() in ENV_PLACEHOLDERS or val.startswith("${") or set(val) <= set("x*."):
            continue
        hits.append(f"{key}={redact(val, 3)}")
        if len(hits) >= 3:
            break
    return (True, "; ".join(hits)) if hits else (False, None)


EXPOSURE_CHECKS = [
    ("/.env", lambda b, h: _env_secret(b)),
    ("/.env.local", lambda b, h: _env_secret(b)),
    ("/.env.production", lambda b, h: _env_secret(b)),
    ("/.env.staging", lambda b, h: _env_secret(b)),
    ("/.env.backup", lambda b, h: _env_secret(b)),
    (
        "/.npmrc",
        lambda b, h: (
            bool(re.search(r"_authToken\s*=\s*(?!\$\{)[A-Za-z0-9_\-\.]{16,}", b)),
            "Exposed .npmrc with registry _authToken",
        ),
    ),
    (
        "/.docker/config.json",
        lambda b, h: (
            '"auths"' in b and bool(re.search(r'"auth"\s*:\s*"[A-Za-z0-9+/=]{16,}"', b)),
            "Exposed Docker config.json with registry credentials",
        ),
    ),
    (
        "/.kube/config",
        lambda b, h: (
            "apiVersion:" in b and "clusters:" in b and ("client-certificate-data:" in b or "token:" in b),
            "Exposed Kubernetes kubeconfig file",
        ),
    ),
    ("/.git/config", lambda b, h: ("[core]" in b or '[remote "origin"]' in b, "git config present")),
    ("/.git/HEAD", lambda b, h: (b.strip().startswith("ref: refs/"), "git HEAD: " + b.strip()[:40])),
    ("/actuator/env", lambda b, h: ("propertySources" in b, "Spring actuator env JSON")),
    ("/actuator/configprops", lambda b, h: ("contexts" in b and "beans" in b, "Spring actuator configprops exposed")),
    ("/actuator/mappings", lambda b, h: ("dispatcherServlets" in b, "Spring actuator mappings exposed")),
    (
        "/actuator/heapdump",
        lambda b, h: (
            h.get("Content-Type", "").startswith("application/octet-stream")
            and int(h.get("Content-Length") or 0) > 500_000,
            "heapdump binary served (>500KB)",
        ),
    ),
    ("/debug/vars", lambda b, h: ("memstats" in b.lower() or "cmdline" in b.lower(), "Go expvar exposed")),
    (
        "/server-status",
        lambda b, h: ("apache server status for" in b.lower() and "scoreboard" in b.lower(), "Apache server-status exposed"),
    ),
    (
        "/metrics",
        lambda b, h: (
            "# HELP " in b
            and (
                bool(re.search(r"\b(?:10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)\b", b))
                or any(k in b.lower() for k in ("jdbc:", "postgres", "redis://", "scrape_url", "internal_"))
            ),
            "Prometheus metrics endpoint exposing internal host/service metadata",
        ),
    ),
    ("/appsettings.json", lambda b, h: ("ConnectionStrings" in b or _env_secret(b)[0], "ASP.NET appsettings.json config exposed")),
    (
        "/docker-compose.yml",
        lambda b, h: (
            "services:" in b and any(k in b.lower() for k in ("password", "secret", "token", "api_key")),
            "Docker Compose config with credentials exposed",
        ),
    ),
    ("/.aws/credentials", lambda b, h: ("[default]" in b and "aws_access_key_id" in b.lower(), "AWS credentials file exposed")),
    ("/telescope/requests", lambda b, h: ('"entries"' in b and '"batch_id"' in b, "Laravel Telescope requests exposed")),
    (
        "/terraform.tfstate",
        lambda b, h: ('"terraform_version"' in b and '"resources"' in b, "Terraform state file exposed"),
    ),
    (
        "/terraform.tfstate.backup",
        lambda b, h: ('"terraform_version"' in b and '"resources"' in b, "Terraform backup state file exposed"),
    ),
    (
        "/actuator/httptrace",
        lambda b, h: ('"traces"' in b and '"request"' in b and '"headers"' in b, "Spring Actuator httptrace leaking request headers"),
    ),
    (
        "/actuator/httpexchanges",
        lambda b, h: ('"exchanges"' in b and '"request"' in b and '"headers"' in b, "Spring Boot 3 Actuator httpexchanges leaking request headers"),
    ),
    (
        "/WEB-INF/web.xml",
        lambda b, h: ("<web-app" in b.lower() and any(t in b.lower() for t in ("<servlet", "<filter", "<security-constraint")), "Java WEB-INF/web.xml exposed"),
    ),
]

HIGH_CLAIMABLE_SUFFIXES = (
    "s3.amazonaws.com", "s3-website", "s3-accelerate",
    "azurewebsites.net", "blob.core.windows.net", "web.core.windows.net", "trafficmanager.net",
    "herokuapp.com", "herokussl.com", "github.io", "gitlab.io", "bitbucket.io",
    "netlify.app", "vercel.app", "pages.dev", "surge.sh", "fly.dev", "onrender.com",
    "firebaseapp.com", "web.app", "readthedocs.io", "tumblr.com",
    "zendesk.com", "helpjuice.com", "helpscout.net", "readme.io",
    "canny.io", "teamwork.com", "pantheon.io", "pantheonsite.io", "myshopify.com",
    "ghost.io", "webflow.io", "wordpress.com",
    "fastly.net", "unbouncepages.com", "cargo.site", "statuspage.io",
    "freshdesk.com", "kinsta.cloud",
)
SERVICE_APEXES = (
    "azurewebsites.net", "cloudapp.azure.com", "herokuapp.com", "github.io",
    "gitlab.io", "netlify.app", "vercel.app", "pages.dev", "workers.dev",
    "web.app", "firebaseapp.com", "surge.sh", "readthedocs.io", "myshopify.com",
)
TAKEOVER_BODY_SIGS = [
    ("NoSuchBucket", "high", ("amazonaws.com", "s3-website", "s3-accelerate")),
    ("The specified bucket does not exist", "high", ("amazonaws.com", "s3-website", "s3-accelerate", "storage.googleapis.com")),
    ("There isn't a GitHub Pages site here", "high", ("github.io",)),
    ("fastly error: unknown domain", "high", ("fastly.net",)),
    ("No such app", "high", ("herokuapp.com", "herokussl.com")),
    ("there is no app configured at that hostname", "high", ("herokuapp.com", "herokussl.com")),
    ("DEPLOYMENT_NOT_FOUND", "high", ("vercel.app", "vercel-dns.com")),
    ("Not Found - Request ID:", "high", ("netlify.app", "netlify.com")),
    ("Sorry, this shop is currently unavailable", "high", ("myshopify.com",)),
    ("project not found", "high", ("surge.sh", "gitlab.io", "bitbucket.io", "readthedocs.io", "readme.io", "pages.dev")),
    ("The thing you were looking for is no longer here", "high", ("ghost.io", "webflow.io", "pantheonsite.io", "pantheon.io")),
    ("Project doesnt exist... yet!", "high", ("readme.io",)),
    ("404 error unknown site!", "high", ("pantheonsite.io", "pantheon.io")),
    ("404 error unknown site", "high", ("pantheonsite.io", "pantheon.io")),
    ("the requested content does not exist", "high", ("web.core.windows.net", "blob.core.windows.net", "azurewebsites.net")),
    ("The specified resource does not exist", "high", ("blob.core.windows.net", "web.core.windows.net")),
    ("unknown to read the docs", "high", ("readthedocs.io",)),
    ("this help center no longer exists", "high", ("zendesk.com", "helpscout.net", "helpjuice.com", "freshdesk.com")),
    ("help center closed", "high", ("zendesk.com", "helpscout.net", "helpjuice.com", "freshdesk.com")),
    ("Do you want to register", "medium", ("wordpress.com", "tumblr.com", "cargo.site", "unbouncepages.com")),
    ("Repository not found", "medium", ("bitbucket.io", "gitlab.io")),
]


def check_ns_takeover(host: str, policy: ProgramPolicy) -> dict | None:
    """Detect broken third-party NS delegations (dual-DoH SERVFAIL/REFUSED with claimable NS host)."""
    if not policy.in_scope(host) or len(host.split(".")) < 3:
        return None
    a_cf, st_cf = dns_lookup_record(host, "A", DOH_ENDPOINTS[0][1])
    if st_cf not in (2, 5) or a_cf:
        return None
    a_gg, st_gg = dns_lookup_record(host, "A", DOH_ENDPOINTS[1][1])
    if st_gg not in (2, 5) or a_gg:
        return None

    ns_cf, _ = dns_lookup_record(host, "NS", DOH_ENDPOINTS[0][1])
    ns_gg, _ = dns_lookup_record(host, "NS", DOH_ENDPOINTS[1][1])
    ns_all = sorted(set(ns_cf) | set(ns_gg))
    if not ns_all or not any(sfx in ns for ns in ns_all for sfx in CLAIMABLE_NS_SUFFIXES):
        return None

    parent = host.split(".", 1)[1]
    _, p_st = dns_lookup_record(parent, "A", DOH_ENDPOINTS[0][1])
    if p_st != 0:
        return None

    return {
        "type": "takeover",
        "url": f"https://{host}",
        "host": host,
        "severity_hint": "high",
        "confidence": "strong",
        "evidence": f"Dual-DoH SERVFAIL/REFUSED with delegated NS ({', '.join(ns_all[:4])})",
        "request_evidence": f"$ dig {host} NS +short\n$ dig {host} A",
        "response_evidence": (
            f"Cloudflare DoH (1.1.1.1): A status={st_cf} | NS={', '.join(ns_cf[:4]) or '-'}\n"
            f"Google DoH (8.8.8.8):     A status={st_gg} | NS={', '.join(ns_gg[:4]) or '-'}\n"
            f"Parent ({parent}): status={p_st}"
        ),
        "next": "Verifikasi apakah hosted zone NS pada DNS provider masih belum diklaim dan masuk scope program.",
    }


AZURE_REGIONAL_HASH_RE = re.compile(r"-[a-z0-9]{12,}\.[a-z0-9\-]+-\d+\.azurewebsites\.net$", re.IGNORECASE)
FRESHDESK_LB_RE = re.compile(r"fd[a-z0-9]+-lb\d+\.freshdesk\.com$", re.IGNORECASE)
_AZURE_LOCK_SUFFIXES = (
    ".azurewebsites.net",
    ".cloudapp.azure.com",
    ".blob.core.windows.net",
    ".web.core.windows.net",
    ".trafficmanager.net",
)
_ACTIVE_TLS_LOCK_PROVIDERS = (
    "fastly.net",
    "github.io",
    "gitlab.io",
    "vercel.app",
    "netlify.app",
    "pages.dev",
    "herokuapp.com",
    "herokussl.com",
)


def _domain_ancestors(host: str) -> list[str]:
    """Return host and ancestor domains down to the 2-label apex (capped at 4 levels)."""
    parts = [p for p in host.lower().strip(".").split(".") if p]
    if len(parts) < 2:
        return []
    return [".".join(parts[i:]) for i in range(len(parts) - 1)][:4]


def _has_azure_asuid_lock(host: str) -> bool:
    """Return True if an Azure asuid.<host> TXT verification record blocks cross-tenant takeover."""
    vals, st = dns_lookup_record(f"asuid.{host}", "TXT", DOH_ENDPOINTS[0][1])
    return st == 0 and bool(vals)


def _has_github_pages_lock(host: str, cname: str) -> bool:
    """Return True if a GitHub Pages domain-verification TXT lock blocks external custom-domain claims."""
    owner = cname.lower().rstrip(".").removesuffix(".github.io").split(".")[-1]
    if not owner:
        return False
    owners = [owner]
    if "-" in owner:
        prefix = owner.split("-", 1)[0]
        if prefix and prefix not in owners:
            owners.append(prefix)
    for dom in _domain_ancestors(host):
        for own in owners:
            for pfx in ("_github-pages-challenge-", "_github-challenge-"):
                vals, st = dns_lookup_record(f"{pfx}{own}.{dom}", "TXT", DOH_ENDPOINTS[0][1])
                if st == 0 and vals:
                    return True
    return False


def _has_vercel_txt_lock(host: str) -> bool:
    """Return True if a _vercel.<domain> TXT verification record blocks external domain claims."""
    for dom in _domain_ancestors(host):
        vals, st = dns_lookup_record(f"_vercel.{dom}", "TXT", DOH_ENDPOINTS[0][1])
        if st == 0 and vals:
            return True
    return False


def _has_active_host_tls_cert(host: str, timeout: float = 5.0) -> bool:
    """Return True when port 443 serves a verified TLS cert matching host or its single-level wildcard."""
    host_l = host.lower().strip(".")
    if not host_l:
        return False
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host_l, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host_l) as ssock:
                cert = ssock.getpeercert() or {}
    except Exception:
        return False

    names: list[str] = [
        str(val).lower().strip(".")
        for kind, val in cert.get("subjectAltName", ())
        if kind == "DNS" and val
    ]
    for rdn in cert.get("subject", ()):
        for k, v in rdn:
            if k == "commonName" and v:
                names.append(str(v).lower().strip("."))

    for name in names:
        if name == host_l:
            return True
        if name.startswith("*."):
            parent = name[2:]
            if parent and host_l.endswith("." + parent) and host_l.count(".") == parent.count(".") + 1:
                return True
    return False


def check_takeover(host: str, policy: ProgramPolicy) -> dict | None:
    """
    Verify claimable subdomain takeovers across dual independent DoH resolvers
    (Cloudflare 1.1.1.1 + Google 8.8.8.8). Non-claimable CDN/ELB/locked records are ignored.
    """
    if not policy.in_scope(host):
        return None
    cns_cf, ips_cf = dns_lookup(host, DOH_ENDPOINTS[0][1])
    if not cns_cf:
        if ips_cf == ["servfail-guard"]:
            return check_ns_takeover(host, policy)
        return None
    cname = cns_cf[-1]
    cname_l = cname.lower().strip(".")
    if cname_l.endswith(".map.fastly.net") or AZURE_REGIONAL_HASH_RE.search(cname_l) or FRESHDESK_LB_RE.search(cname_l):
        return None
    claimable = any(cname_l.endswith(sfx) or sfx in cname_l for sfx in HIGH_CLAIMABLE_SUFFIXES)
    if not claimable or cname_l in SERVICE_APEXES:
        return None

    _, ips_cf = dns_lookup(cname, DOH_ENDPOINTS[0][1])
    if not ips_cf:
        # Second-resolver confirmation via Google DoH
        cns_gg, _ = dns_lookup(host, DOH_ENDPOINTS[1][1])
        _, ips_gg = dns_lookup(cname, DOH_ENDPOINTS[1][1])
        if not ips_gg and (not cns_gg or cns_gg[-1] == cname):
            if cname_l.endswith(".freshdesk.com"):
                _, fd_st = dns_lookup_record(cname, "A", DOH_ENDPOINTS[0][1])
                if fd_st == 0:
                    return None
            if any(cname_l.endswith(s) for s in _AZURE_LOCK_SUFFIXES) and _has_azure_asuid_lock(host):
                return None
            return {
                "type": "takeover",
                "url": f"https://{host}",
                "host": host,
                "severity_hint": "high",
                "confidence": "strong",
                "evidence": f"Dual-DoH verified dangling CNAME: {host} -> {cname} (NXDOMAIN on Cloudflare & Google DNS)",
                "request_evidence": f"$ dig {host} CNAME +short\n$ dig {cname} A +short",
                "response_evidence": (
                    f"Cloudflare DoH (1.1.1.1): {host} CNAME -> {' -> '.join(cns_cf)} | A = NXDOMAIN\n"
                    f"Google DoH (8.8.8.8):     {host} CNAME -> {' -> '.join(cns_gg or cns_cf)} | A = NXDOMAIN"
                ),
                "next": "Pastikan subdomain masuk scope policy; klaim resource di provider bila diizinkan aturan program untuk PoC.",
            }
        return None

    r, _ = http_get(f"https://{host}/")
    if r is not None and r.status_code in (400, 403, 404, 410, 500, 502):
        body = getattr(r, "_nova_body", b"")[:4000].decode("utf-8", "ignore")
        body_l = body.lower()
        for sig, sev, req_suffixes in TAKEOVER_BODY_SIGS:
            if not any(s in cname_l for s in req_suffixes):
                continue
            if sig.lower() in body_l:
                if cname_l.endswith(".github.io") and _has_github_pages_lock(host, cname_l):
                    return None
                if ("vercel.app" in cname_l or "vercel-dns.com" in cname_l) and _has_vercel_txt_lock(host):
                    return None
                if any(cname_l.endswith(s) for s in _AZURE_LOCK_SUFFIXES) and _has_azure_asuid_lock(host):
                    return None
                if any(p in cname_l for p in _ACTIVE_TLS_LOCK_PROVIDERS) and _has_active_host_tls_cert(host):
                    return None
                return {
                    "type": "takeover",
                    "url": f"https://{host}",
                    "host": host,
                    "severity_hint": sev,
                    "confidence": "strong",
                    "evidence": f"CNAME -> {cname}; HTTP {r.status_code} provider signature: '{sig}'",
                    "request_evidence": f"GET / HTTP/1.1\nHost: {host}",
                    "response_evidence": _format_resp_evidence(r, body[:600]),
                    "next": "Verifikasi manual ketersediaan resource di provider & cek policy program.",
                }
    return None


_INFRA_COOKIE_PREFIXES = (
    "__cf_bm", "_cfuvid", "cf_clearance", "__cfduid", "__cflb", "__cfruid",
    "awsalb", "awsalbcors", "awsalbtg", "awsalbtgcors",
    "ak_bmsc", "bm_sz", "bm_sv", "_abck", "akavpau_",
    "incap_ses_", "visid_incap_", "nlbi_", "datadome",
    "_ga", "_gid", "_gat", "_fbp", "_gcl_", "optimizely", "intercom-",
    "ts01", "bigipserver", "route", "ingresses", "gcp-ia",
)
_COOKIE_ATTR_NAMES = {
    "expires", "max-age", "domain", "path", "samesite", "priority", "version",
}
_TRIVIAL_CORS_STUB_KEYS = {
    "documentation_url", "docs", "docs_url", "doc_url", "version", "status",
    "ok", "healthy", "health", "service", "name", "message", "msg",
    "env", "environment", "timestamp", "time", "uptime", "build", "commit", "revision",
}


def _has_app_session_cookie(set_cookie_header: str) -> bool:
    """Return True if Set-Cookie includes a non-CDN/non-WAF application cookie."""
    if not set_cookie_header:
        return False
    # Split combined Set-Cookie headers safely without breaking on comma inside Expires=Tue, 29 Dec...
    parts = re.split(r",\s*(?=[A-Za-z0-9_.\-]+=)", set_cookie_header.strip())
    for raw_part in parts:
        name = raw_part.split("=", 1)[0].strip().lower()
        if not name or name in _COOKIE_ATTR_NAMES or " " in name:
            continue
        if any(name == pfx or name.startswith(pfx) for pfx in _INFRA_COOKIE_PREFIXES):
            continue
        return True
    return False


def _is_trivial_public_cors_stub(body: str) -> bool:
    """Return True when a JSON body is only a small public metadata/documentation stub."""
    try:
        parsed = json.loads(body)
    except Exception:
        return False
    if isinstance(parsed, dict) and 0 < len(parsed) <= 3:
        if all(str(k).lower() in _TRIVIAL_CORS_STUB_KEYS for k in parsed):
            return True
    return False


def check_cors(url: str) -> dict | None:
    """Check arbitrary and prefix/suffix regex-bypass Origin reflection WITH Credentials: true on sensitive responses."""
    parsed = urlparse(url)
    host_l = (parsed.hostname or "").lower().strip(".")
    origins = ["https://nova-cors-canary.example.com"]
    parts = host_l.split(".")
    if len(parts) >= 2:
        origins.append(f"https://{host_l}.nova-cors.example")
        origins.append(f"https://novacors{'.'.join(parts[-2:])}")

    for origin in origins:
        r, _ = http_get(url, extra_headers={"Origin": origin})
        if r is None or r.status_code != 200:
            continue
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        acac = r.headers.get("Access-Control-Allow-Credentials", "")
        if acao == origin and acac.lower() == "true":
            ct = r.headers.get("Content-Type", "").lower()
            body = getattr(r, "_nova_body", b"")[:2000].decode("utf-8", "ignore").strip()
            if "text/html" in ct or body.lstrip()[:1] == "<":
                return None
            # Empty 0-byte root pings or generic OK healthchecks (e.g. Algolia DSN nodes) leak no session data.
            if len(body) < 30 or body.lower() in ('{}', '[]', '{"status":"ok"}', 'ok'):
                return None
            if is_public_blockchain_or_ticker_json(body, url) or _is_trivial_public_cors_stub(body):
                return None
            vary = r.headers.get("Vary", "").lower()
            set_cookie = r.headers.get("Set-Cookie", "")
            acah = r.headers.get("Access-Control-Allow-Headers", "").lower()
            has_real_sensitive = _has_real_sensitive_json_data(body) and not _is_public_guest_jwt(body)
            has_app_cookie = _has_app_session_cookie(set_cookie)
            if not has_real_sensitive:
                if not (has_app_cookie or "cookie" in vary):
                    return None
                if len(body) < 80 or "authorization" in acah:
                    return None
            return {
                "type": "cors",
                "url": url,
                "host": parsed.netloc.lower(),
                "severity_hint": "high",
                "confidence": "strong",
                "evidence": f"ACAO reflects untrusted Origin ({origin}) + Credentials: true on stateful/sensitive response",
                "request_evidence": f"GET {parsed.path or '/'} HTTP/1.1\nHost: {parsed.netloc}\nOrigin: {origin}",
                "response_evidence": _format_resp_evidence(r, body[:500]),
                "next": "Uji pada endpoint terautentikasi untuk memastikan respons membawa data sensitif user.",
            }
    return None


GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/api/v1/graphql", "/v1/graphql", "/v2/graphql")
GRAPHQL_SENSITIVE_QUERIES = {
    "users", "allusers", "accounts", "customers", "orders", "members",
    "organizations", "tenants", "auditlogs", "apikeys", "tokens",
    "settings", "secrets", "clients", "invoices", "payments", "employees",
}
GRAPHQL_SCALAR_PREFS = ("id", "email", "name", "username", "phone", "role", "token", "status")


def _graphql_unwrap_type_name(type_obj: dict | None) -> str | None:
    """Unwrap GraphQL type wrappers (LIST/NON_NULL) to the underlying type name."""
    cur = type_obj
    for _ in range(4):
        if not isinstance(cur, dict):
            return None
        if cur.get("name"):
            return cur["name"]
        cur = cur.get("ofType")
    return None


def _graphql_pick_scalar_selection(return_type: dict | None, type_map: dict[str, dict]) -> str:
    """Choose safe scalar subfields for a read-only GraphQL query."""
    tname = _graphql_unwrap_type_name(return_type)
    tinfo = type_map.get(tname or "")
    fields = (tinfo or {}).get("fields") or []
    if not fields:
        return ""
    scalars = []
    for f in fields:
        if not isinstance(f, dict) or not f.get("name"):
            continue
        ft = f.get("type") or {}
        if ft.get("kind") in ("SCALAR", "ENUM", None):
            scalars.append(f["name"])
    chosen = [s for s in GRAPHQL_SCALAR_PREFS if s in scalars]
    if not chosen:
        chosen = scalars[:3]
    if not chosen:
        chosen = ["__typename"]
    return "{ " + " ".join(chosen[:5]) + " }"


def check_graphql(base_url: str, program: str = "") -> dict | None:
    """Check GraphQL introspection and verify zero-arg sensitive read-only queries for actual data leaks."""
    if program.lower() == "shopify":
        return None
    query_payload = json.dumps(
        {
            "query": (
                "{ __schema { "
                "queryType { name fields { name args { name type { kind } } type { name kind ofType { name kind } } } } "
                "mutationType { name fields { name } } "
                "types { name kind fields { name type { kind } } } "
                "} }"
            )
        }
    )
    for p in GRAPHQL_PATHS:
        url = base_url.rstrip("/") + p
        r, _ = http_get(
            url,
            method="POST",
            body=query_payload,
            extra_headers={"Content-Type": "application/json"},
        )
        if r is None or r.status_code != 200:
            continue
        body = getattr(r, "_nova_body", b"")[:40_000].decode("utf-8", "ignore")
        if "__schema" not in body:
            continue
        try:
            schema = json.loads(body).get("data", {}).get("__schema", {})
        except Exception:
            continue
        q_fields = (schema.get("queryType") or {}).get("fields") or []
        type_map = {t["name"]: t for t in (schema.get("types") or []) if isinstance(t, dict) and t.get("name")}

        candidates = []
        for qf in q_fields:
            if not isinstance(qf, dict) or not qf.get("name"):
                continue
            args = qf.get("args") or []
            if any((a.get("type") or {}).get("kind") == "NON_NULL" for a in args if isinstance(a, dict)):
                continue
            norm = re.sub(r"[^a-z0-9]", "", qf["name"].lower())
            if norm in GRAPHQL_SENSITIVE_QUERIES:
                candidates.append(qf)

        parsed = urlparse(url)
        for qf in candidates[:3]:
            sel = _graphql_pick_scalar_selection(qf.get("type"), type_map)
            gql_read = f"{{ {qf['name']} {sel} }}" if sel else f"{{ {qf['name']} }}"
            read_payload = json.dumps({"query": gql_read})
            qr, _ = http_get(
                url,
                method="POST",
                body=read_payload,
                extra_headers={"Content-Type": "application/json"},
                max_bytes=30_000,
            )
            if qr is None or qr.status_code != 200:
                continue
            qbody = getattr(qr, "_nova_body", b"").decode("utf-8", "ignore").strip()
            qbody_l = qbody.lower()
            if len(qbody) < 30 or '"errors"' in qbody_l or any(err in qbody_l for err in API_ERROR_MARKERS):
                continue
            if _has_real_sensitive_json_data(qbody):
                return {
                    "type": "unauth-api",
                    "url": url,
                    "host": parsed.netloc.lower(),
                    "severity_hint": "high",
                    "confidence": "strong",
                    "evidence": f"Unauthenticated GraphQL query '{qf['name']}' returned sensitive data on {parsed.path}",
                    "request_evidence": (
                        f"POST {parsed.path} HTTP/1.1\nHost: {parsed.netloc}\n"
                        f"Content-Type: application/json\n\n{read_payload}"
                    ),
                    "response_evidence": _format_resp_evidence(qr, _redact_body_secrets(qbody[:800])),
                    "next": "Verifikasi ulang query GraphQL di atas tanpa cookie/auth token sebelum mengirim laporan.",
                }
    return None


def _redact_body_secrets(body: str) -> str:
    """Redact raw secret values inside an exposure excerpt while preserving key names."""
    def _repl(m):
        return f"{m.group(1)}={redact(m.group(2).strip(), 3)}"
    return ENV_KEY_RE.sub(_repl, body[:1200])


def check_exposures(base_url: str, catchall: bool) -> list[dict]:
    """
    Check sensitive configuration exposure paths with a double-tap canary check
    to guarantee the host is not serving a catch-all 200 OK response.
    """
    if catchall:
        return []
    findings = []
    parsed_base = urlparse(base_url)

    for path, verdict in EXPOSURE_CHECKS:
        url = base_url.rstrip("/") + path
        r, _ = http_get(url)
        if r is None or r.status_code != 200:
            continue
        body = getattr(r, "_nova_body", b"")[:60_000].decode("utf-8", "ignore")
        ct = r.headers.get("Content-Type", "")
        if ct.startswith("text/html") or body.lstrip()[:1] == "<":
            continue
        ok, evidence = verdict(body, r.headers)
        if not ok:
            continue

        # Double-tap canary verification on the same host/directory
        parent = path.rsplit("/", 1)[0]
        canary_path = f"{parent}/nova-canary-{random.randint(10000, 99999)}"
        rc, _ = http_get(base_url.rstrip("/") + canary_path)
        if rc is not None and rc.status_code == 200:
            c_body = getattr(rc, "_nova_body", b"")[:60_000].decode("utf-8", "ignore")
            c_ok, _ = verdict(c_body, rc.headers)
            if c_ok or abs(len(c_body) - len(body)) < 60:
                continue

        safe_excerpt = (
            "[Binary heapdump stream > 500KB]"
            if path == "/actuator/heapdump"
            else _redact_body_secrets(body)
        )
        findings.append(
            {
                "type": "exposure",
                "url": url,
                "host": parsed_base.netloc.lower(),
                "severity_hint": "critical",
                "confidence": "strong",
                "evidence": evidence or path,
                "request_evidence": f"GET {path} HTTP/1.1\nHost: {parsed_base.netloc}",
                "response_evidence": _format_resp_evidence(r, safe_excerpt),
                "next": "Verifikasi manual di browser incognito, screenshot bukti, lalu kirim laporan.",
            }
        )
        break
    return findings


SERVICE_PROBES = (
    ("/_cat/indices?v", "Elasticsearch _cat/indices", ("elastic", "kibana", "es", "search", "elasticsearch"), lambda b: ("health" in b and "index" in b) or ("green" in b and "docs.count" in b)),
    ("/v2/_catalog", "Docker Registry v2 Catalog", ("registry", "docker", "harbor", "acr", "ecr"), lambda b: b.lstrip().startswith("{") and '"repositories"' in b),
    ("/api/v2.0/projects", "Harbor Container Registry", ("harbor", "registry", "docker"), lambda b: b.lstrip().startswith("[") and ('"project_id"' in b or '"owner_name"' in b)),
    ("/api/json", "Jenkins CI API", ("jenkins", "hudson", "ci", "build"), lambda b: '"jobs"' in b and ('"nodeName"' in b or '"mode"' in b or '"assignedLabels"' in b)),
    ("/api/v1/dags", "Apache Airflow API", ("airflow", "dag", "etl", "data"), lambda b: '"dags"' in b and '"dag_id"' in b),
    ("/api/2.0/mlflow/experiments/search", "MLflow Tracking Server", ("mlflow", "ml", "model", "ai"), lambda b: '"experiments"' in b and '"experiment_id"' in b),
    ("/api/contents", "Jupyter Notebook Server", ("jupyter", "notebook", "lab"), lambda b: '"content"' in b and '"type"' in b and '"writable"' in b),
    ("/api/datasources", "Grafana Datasources API", ("grafana", "monitor", "metrics", "obs"), lambda b: b.lstrip().startswith("[") and '"type"' in b and ('"url"' in b or '"database"' in b)),
    ("/api/v1/targets", "Prometheus Targets API", ("prometheus", "prom", "metrics", "monitor"), lambda b: '"activeTargets"' in b and '"scrapeUrl"' in b),
    ("/v1/catalog/services", "HashiCorp Consul Catalog", ("consul", "service", "mesh", "infra"), lambda b: b.lstrip().startswith("{") and '"consul"' in b.lower()),
    ("/api/v1/namespaces", "Kubernetes API Server", ("kube", "k8s", "cluster"), lambda b: '"NamespaceList"' in b and '"metadata"' in b),
    ("/_all_dbs", "Apache CouchDB Databases", ("couch", "db"), lambda b: b.lstrip().startswith("[") and ('"_users"' in b or '"_replicator"' in b)),
    ("/api/status", "Kibana Status API", ("kibana", "elastic"), lambda b: '"version"' in b and '"statuses"' in b),
    ("/api/overview", "RabbitMQ Management API", ("rabbitmq", "amqp", "rabbit"), lambda b: '"rabbitmq_version"' in b and '"cluster_name"' in b),
    ("/api/status", "Portainer Control API", ("portainer", "docker"), lambda b: '"Version"' in b and '"InstanceID"' in b),
    ("/_ignition/health-check", "Laravel Ignition Health", ("laravel", "ignition", "php"), lambda b: '"can_execute_commands"' in b),
    ("/telescope/telescope-api/requests", "Laravel Telescope API", ("laravel", "telescope"), lambda b: '"entries"' in b and ('"batch_id"' in b or '"method"' in b)),
    ("/_profiler/latest", "Symfony Profiler Exposed", ("symfony", "_profiler"), lambda b: ("sf-toolbar" in b.lower() or '"token"' in b.lower()) and "method" in b.lower()),
    ("/actuator/gateway/routes", "Spring Cloud Gateway Routes", ("actuator", "spring", "gateway", "swagger"), lambda b: '"route_id"' in b and '"uri"' in b),
    ("/actuator/sessions", "Spring Actuator Sessions", ("actuator", "spring", "session"), lambda b: '"sessions"' in b and b.lstrip().startswith("{")),
    ("/api/cluster_status", "Ray Distributed AI Cluster API", ("ray", "ml", "ai", "compute", "gpu"), lambda b: '"result"' in b and ('"cluster_status"' in b or '"autoscaler_report"' in b)),
    ("/api/http/routers", "Traefik Reverse-Proxy Routers API", ("traefik", "proxy", "ingress", "edge", "gateway"), lambda b: b.lstrip().startswith("[") and '"entryPoints"' in b and '"rule"' in b and '"service"' in b),
    ("/api/v1/applications", "Argo CD Applications API", ("argocd", "argo", "gitops", "deploy", "cd"), lambda b: '"items"' in b and '"repoURL"' in b and '"destination"' in b),
    ("/api/v1/workflows", "Argo Workflows Server API", ("argo", "workflow", "ci", "pipeline"), lambda b: '"items"' in b and '"entrypoint"' in b and '"templates"' in b),
    ("/collections", "Qdrant Vector Database API", ("qdrant", "vector", "rag", "embed", "ai"), lambda b: b.lstrip().startswith("{") and '"collections"' in b and '"result"' in b and '"time"' in b),
    ("/api/session/properties", "Metabase Unfinished Setup Token Leak", ("metabase", "bi", "analytics", "data"), lambda b: b.lstrip().startswith("{") and bool(re.search(r'"setup-token"\s*:\s*"[0-9a-f\-]{20,}"', b))),
    ("/api/tags", "Ollama LLM Server API", ("ollama", "llm", "ai", "ml", "inference", "gpu", "model"), lambda b: b.lstrip().startswith("{") and '"models"' in b and '"digest"' in b and '"size"' in b),
    ("/api/v1/collections", "ChromaDB Vector Database API", ("chroma", "vector", "rag", "ai", "embed"), lambda b: b.lstrip().startswith("[") and '"id"' in b and '"name"' in b and '"metadata"' in b),
    ("/v1/schema", "Weaviate Vector Database Schema", ("weaviate", "vector", "search", "ai"), lambda b: b.lstrip().startswith("{") and '"classes"' in b and '"properties"' in b),
    ("/api/v1/dashboard/", "Apache Superset BI Dashboards API", ("superset", "bi", "analytics", "dashboard", "data"), lambda b: b.lstrip().startswith("{") and '"result"' in b and '"dashboard_title"' in b and '"count"' in b),
    ("/api/v1/namespaces", "Temporal Workflow Namespaces API", ("temporal", "workflow", "jobs", "queue"), lambda b: b.lstrip().startswith("{") and '"namespaces"' in b and '"namespaceInfo"' in b),
    ("/api/admin/settings", "Prefect Workflow Server Settings", ("prefect", "workflow", "etl", "data"), lambda b: b.lstrip().startswith("{") and ("PREFECT_API_DATABASE_CONNECTION_URL" in b or "PREFECT_HOME" in b)),
    ("/api/v1/chatflows", "Flowise Unauthenticated Chatflows API", ("flowise", "chatflow", "agent", "llm", "ai", "rag", "bot"), lambda b: b.lstrip().startswith("[") and '"flowData"' in b and '"id"' in b and '"name"' in b),
    ("/api/v1/flows/", "Langflow Unauthenticated Flows API", ("langflow", "flow", "agent", "llm", "ai", "rag"), lambda b: b.lstrip().startswith("[") and '"data"' in b and '"nodes"' in b and '"edges"' in b),
    ("/v1/models", "vLLM Unauthenticated Inference API", ("vllm", "llm", "inference", "gpu", "ai", "ml", "model"), lambda b: b.lstrip().startswith("{") and '"object"' in b and '"vllm"' in b.lower() and '"data"' in b),
    ("/model/info", "LiteLLM Unauthenticated Proxy Routing API", ("litellm", "llm", "proxy", "gateway", "ai", "openai"), lambda b: b.lstrip().startswith("{") and '"litellm_params"' in b and '"model_name"' in b),
    ("/system_stats", "ComfyUI Unauthenticated Execution Node", ("comfyui", "comfy", "diffusion", "gpu", "image", "ai"), lambda b: b.lstrip().startswith("{") and '"comfyui_version"' in b and '"devices"' in b),
    ("/api/config", "Open WebUI Unclaimed Admin Onboarding", ("open-webui", "openwebui", "webui", "ollama", "chat", "llm", "ai"), lambda b: b.lstrip().startswith("{") and bool(re.search(r'"onboarding"\s*:\s*true', b)) and ('"features"' in b or '"webui"' in b.lower())),
    ("/rest/settings", "n8n Unclaimed Owner Setup Exposure", ("n8n", "workflow", "automation", "webhook", "agent"), lambda b: b.lstrip().startswith("{") and bool(re.search(r'"showSetupOnFirstLoad"\s*:\s*true', b)) and ('"versionCli"' in b or '"n8n"' in b.lower())),
    ("/console/api/setup", "Dify Unclaimed Admin Setup Exposure", ("dify", "llm", "agent", "workflow", "ai"), lambda b: b.lstrip().startswith("{") and bool(re.search(r'"step"\s*:\s*"not_started"', b))),
    ("/sse", "Exposed Unauthenticated MCP SSE Endpoint", ("mcp", "agent", "llm", "tool", "ai", "assistant"), lambda b: "event: endpoint" in b and "data:" in b and "/" in b),
    ("/api/workers", "Celery Flower Unauthenticated Workers API", ("flower", "celery", "worker", "queue", "task", "jobs"), lambda b: b.lstrip().startswith("{") and ('"active_queues"' in b or ('"registered"' in b and '"broker"' in b))),
    ("/api/clusters", "Kafka UI Unauthenticated Clusters API", ("kafka", "broker", "topic", "stream", "queue", "event"), lambda b: b.lstrip().startswith("[") and '"bootstrapServers"' in b and '"brokerCount"' in b),
    ("/indexes", "Meilisearch Unauthenticated Indexes API", ("meilisearch", "meili", "search", "index"), lambda b: b.lstrip().startswith("{") and '"results"' in b and '"uid"' in b and '"primaryKey"' in b),
    ("/api/v2/alerts", "Alertmanager Unauthenticated Alerts API", ("alertmanager", "alert", "prometheus", "monitor", "obs"), lambda b: b.lstrip().startswith("[") and '"fingerprint"' in b and '"receivers"' in b and '"labels"' in b),
    ("/loki/api/v1/labels", "Grafana Loki Unauthenticated Log Labels API", ("loki", "logs", "logging", "grafana", "obs", "monitor"), lambda b: b.lstrip().startswith("{") and '"status"' in b and '"success"' in b and bool(re.search(r'"data"\s*:\s*\[\s*"[^"]+"', b))),
    ("/v1/jobs", "HashiCorp Nomad Unauthenticated Jobs API", ("nomad", "cluster", "scheduler", "infra", "ops"), lambda b: b.lstrip().startswith("[") and '"JobSummary"' in b and '"Namespace"' in b and '"Status"' in b),
)
_INFRA_HOST_MARKERS = ("ops", "admin", "internal", "monitor", "metrics", "infra", "ci", "data", "ml", "ai", "llm", "agent", "mcp", "kafka", "flow", "logs", "staging", "dev")
_TOP_INFRA_PATHS = ("/_cat/indices?v", "/api/v1/targets", "/api/datasources", "/v2/_catalog", "/api/status", "/api/overview")
_ALT_PORT_SERVICE_HINTS = {
    3000: "grafana flowise",
    5555: "flower celery",
    5601: "kibana",
    6333: "qdrant vector",
    7860: "langflow ai",
    8000: "internal metrics vllm",
    8080: "jenkins actuator swagger kafka",
    8443: "actuator swagger api",
    8888: "jupyter",
    9000: "portainer",
    9090: "prometheus alertmanager",
    9200: "elasticsearch",
    11434: "ollama llm",
    15672: "rabbitmq",
}


def probe_alt_ports(host: str, policy: ProgramPolicy, deadline: float | None = None) -> list[str]:
    """Quickly test high-value internal service ports on an in-scope host."""
    if not policy.in_scope(host):
        return []
    open_urls: list[str] = []
    for port, scheme in ALT_WEB_PORTS:
        if deadline and time.monotonic() > deadline:
            break
        if len(open_urls) >= 3:
            break
        try:
            with socket.create_connection((host, port), timeout=0.8):
                open_urls.append(f"{scheme}://{host}:{port}")
        except Exception:
            continue
    return open_urls


def probe_alt_ports_batch(
    hosts: list[str],
    policy: ProgramPolicy,
    deadline: float | None = None,
    max_workers: int = 24,
) -> dict[str, list[str]]:
    """Concurrently check high-value internal service ports across in-scope hosts (capped at 3 open ports per host)."""
    valid_hosts: list[str] = []
    seen_hosts: set[str] = set()
    for h in hosts:
        if not h or h in seen_hosts or not policy.in_scope(h):
            continue
        seen_hosts.add(h)
        valid_hosts.append(h)
    if not valid_hosts or (deadline and time.monotonic() > deadline):
        return {}

    port_rank = {port: idx for idx, (port, _) in enumerate(ALT_WEB_PORTS)}
    found_by_host: dict[str, list[tuple[int, int, str]]] = {}

    def _probe_one(host: str, port: int, scheme: str) -> tuple[str, int, str] | None:
        if deadline and time.monotonic() > deadline:
            return None
        try:
            with socket.create_connection((host, port), timeout=0.8):
                return (host, port, scheme)
        except Exception:
            return None

    workers = max(1, min(max_workers, len(valid_hosts) * len(ALT_WEB_PORTS)))
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
    try:
        futures = [
            ex.submit(_probe_one, h, port, scheme)
            for h in valid_hosts
            for port, scheme in ALT_WEB_PORTS
        ]
        wait_timeout = max(1.0, deadline - time.monotonic()) if deadline else None
        try:
            for fut in concurrent.futures.as_completed(futures, timeout=wait_timeout):
                try:
                    hit = fut.result()
                except Exception:
                    hit = None
                if not hit:
                    continue
                h, port, scheme = hit
                found_by_host.setdefault(h, []).append((port_rank.get(port, 99), port, scheme))
        except concurrent.futures.TimeoutError:
            _mark_executor_timeout()
    finally:
        ex.shutdown(wait=False, cancel_futures=True)

    results: dict[str, list[str]] = {}
    for h in valid_hosts:
        hits = found_by_host.get(h)
        if not hits:
            continue
        hits.sort(key=lambda item: item[0])
        results[h] = [f"{scheme}://{h}:{port}" for _, port, scheme in hits[:3]]
    return results


def check_exposed_services(
    base_url: str,
    host: str,
    title: str,
    html_body: str,
    is_catchall: bool = False,
    interesting: bool = False,
) -> list[dict]:
    """Run targeted non-destructive probes for exposed engineering/telemetry services with double-tap canary."""
    if is_catchall:
        return []
    parsed_base = urlparse(base_url)
    if '"cluster_name"' in html_body and '"lucene_version"' in html_body:
        return [
            {
                "type": "service-exposure",
                "url": base_url,
                "host": parsed_base.netloc.lower(),
                "severity_hint": "critical",
                "confidence": "strong",
                "evidence": "Elasticsearch cluster info JSON exposed without authentication on root",
                "request_evidence": f"GET / HTTP/1.1\nHost: {parsed_base.netloc}",
                "response_evidence": f"HTTP/1.1 200 OK\n\n{html_body[:600]}",
                "next": "Verifikasi akses read-only ke cluster Elasticsearch lalu laporkan eksposur layanan internal.",
            }
        ]

    context_l = f"{host} {title} {html_body[:1500]}".lower()
    scored_selected: list[tuple[int, int, tuple]] = []
    seen_probes: set[tuple[str, str]] = set()
    for idx, probe in enumerate(SERVICE_PROBES):
        hints = probe[2]
        matched_hints = [h for h in hints if h in context_l]
        if matched_hints:
            # Prioritize exact primary-product hint matches (hints[0]) over broad generic hints ("ai", "llm", "data").
            score = (10 if hints[0] in matched_hints else 0) + len(matched_hints) * 2
            scored_selected.append((score, idx, probe))
            seen_probes.add((probe[0], probe[1]))
    scored_selected.sort(key=lambda item: (-item[0], item[1]))
    selected: list[tuple] = [item[2] for item in scored_selected]

    if interesting and any(m in host.lower() for m in _INFRA_HOST_MARKERS):
        for probe in SERVICE_PROBES:
            key = (probe[0], probe[1])
            if probe[0] in _TOP_INFRA_PATHS and key not in seen_probes:
                selected.append(probe)
                seen_probes.add(key)

    for path, svc_name, _, validator in selected[:8]:
        target_url = base_url.rstrip("/") + path
        r, _ = http_get(target_url, max_bytes=25_000)
        if r is None or r.status_code != 200:
            continue
        ct = r.headers.get("Content-Type", "").lower()
        body = getattr(r, "_nova_body", b"").decode("utf-8", "ignore")
        if path == "/sse" and "text/event-stream" not in ct:
            continue
        if "html" in ct or body.lstrip()[:1] == "<" or not validator(body):
            continue

        parent = path.split("?", 1)[0].rsplit("/", 1)[0]
        canary_path = f"{parent}/nova-svc-canary-{random.randint(10000, 99999)}"
        rc, _ = http_get(base_url.rstrip("/") + canary_path, max_bytes=12_000)
        if rc is not None and rc.status_code == 200:
            c_body = getattr(rc, "_nova_body", b"").decode("utf-8", "ignore")
            if validator(c_body) or abs(len(c_body) - len(body)) < 80:
                continue

        return [
            {
                "type": "service-exposure",
                "url": target_url,
                "host": parsed_base.netloc.lower(),
                "severity_hint": "critical",
                "confidence": "strong",
                "evidence": f"{svc_name} exposed without authentication ({path})",
                "request_evidence": f"GET {path} HTTP/1.1\nHost: {parsed_base.netloc}",
                "response_evidence": _format_resp_evidence(r, _redact_body_secrets(body[:700])),
                "next": "Verifikasi di browser/curl tanpa auth & konfirmasi dampak sebelum submit.",
            }
        ]
    return []


API_ERROR_MARKERS = (
    '"error":',
    '"errors":',
    "unauthorized",
    "missing session",
    "forbidden",
    "not logged in",
    "login required",
    "invalid token",
    "access denied",
    "path not found",
    '"success":false',
    '"success": false',
)

API_SENSITIVE_MARKERS = (
    '"email":',
    '"users":',
    '"token":',
    '"access_token":',
    '"secret":',
    '"password":',
    '"apikey":',
    '"api_key":',
    '"private_key":',
    '"phone":',
    '"balance":',
    '"credentials":',
    '"ssn":',
    '"phone_number":',
    '"credit_card":',
    '"iban":',
    '"api_secret":',
    '"client_secret":',
    '"jwt":',
    '"session_id":',
    '"internal_ip":',
    '"db_host":',
    '"permissions":',
    '"is_admin":',
    '"superadmin"',
)


PUBLIC_PRELOGIN_PATHS = (
    "/public/",
    "/country-list",
    "/config/web",
    "/login",
    "/signin",
    "/authmethods",
    "/auth-methods",
    "/auth/providers",
    "/remote_config",
    "/feature-flags",
    "/actions/users/session-info",
    "/pixel-auth",
    "/analytics-auth",
    "/telemetry-auth",
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
    "/.well-known/jwks.json",
    "/.well-known/assetlinks.json",
    "/.well-known/apple-app-site-association",
    "/wp-json/wp/v2/",
    "/api/v1/assets",
    "/api/v1/tickers",
    "/api/v1/markets",
    "/api/v1/orderbook",
    "/api/v3/ticker",
    "/sys/health",
    "/sys/seal-status",
    "/healthz",
    "/readyz",
    "/livez",
)
_HEALTH_ENDPOINT_SUFFIXES = (
    "/sys/health",
    "/sys/seal-status",
    "/health",
    "/health-check",
    "/healthcheck",
    "/healthz",
    "/readyz",
    "/livez",
    "/ping",
)
SENSITIVE_JSON_FIELD_NAMES = {
    "email", "phone", "phone_number", "ssn", "iban", "credit_card",
    "password", "secret", "api_key", "apikey", "api_secret", "client_secret",
    "private_key", "access_token", "session_id", "jwt", "db_host",
    "internal_ip", "balance", "credentials", "token",
}
_TOKEN_FIELD_NAMES = {"token", "access_token", "jwt", "id_token", "refresh_token", "session_id", "credentials", "accesstoken"}


_USER_IDENTITY_KEYS = {
    "email",
    "phone",
    "phone_number",
    "ssn",
    "iban",
    "credit_card",
    "username",
    "user_id",
    "userid",
    "customer_id",
    "full_name",
    "passport",
}


def _collect_json_keys(node, out: set[str], depth: int = 0) -> None:
    if depth > 6:
        return
    if isinstance(node, dict):
        for k, v in node.items():
            out.add(str(k).lower())
            _collect_json_keys(v, out, depth + 1)
    elif isinstance(node, list):
        for item in node[:20]:
            _collect_json_keys(item, out, depth + 1)


def _has_real_sensitive_json_data(body: str, ignore_token_keys: bool = False) -> bool:
    """Confirm JSON holds concrete sensitive values rather than boolean pre-login UI flags or on-chain/public metadata."""
    if is_public_blockchain_or_ticker_json(body):
        return False
    try:
        parsed = json.loads(body)
    except Exception:
        return not ignore_token_keys

    all_keys: set[str] = set()
    _collect_json_keys(parsed, all_keys)
    has_user_identity = bool(all_keys & _USER_IDENTITY_KEYS)

    allowed_fields = (
        SENSITIVE_JSON_FIELD_NAMES - _TOKEN_FIELD_NAMES
        if ignore_token_keys
        else SENSITIVE_JSON_FIELD_NAMES
    )

    def _walk(node) -> bool:
        if isinstance(node, dict):
            for k, v in node.items():
                kl = str(k).lower()
                if kl in allowed_fields:
                    if kl == "balance" and not has_user_identity:
                        continue
                    if kl == "token":
                        if not isinstance(v, str):
                            continue
                        sv = v.strip()
                        if (
                            len(sv) < 12
                            or " " in sv
                            or sv.lower().startswith(("http://", "https://", "0x"))
                            or re.fullmatch(r"[A-Z0-9._-]{1,12}", sv)
                        ):
                            continue
                        return True
                    if isinstance(v, str) and len(v.strip()) >= 5 and v.strip().lower() not in ("true", "false", "null", "none", "enabled"):
                        return True
                    if isinstance(v, (int, float)) and not isinstance(v, bool) and kl in ("balance", "ssn", "phone", "phone_number"):
                        return True
                    if isinstance(v, list) and any(isinstance(item, dict) for item in v):
                        return True
                if _walk(v):
                    return True
        elif isinstance(node, list):
            for item in node[:20]:
                if _walk(item):
                    return True
        return False

    return _walk(parsed)


def verify_extracted_routes(
    js_url: str,
    routes: list[str],
    policy: ProgramPolicy,
    allow_ai_inspect: bool = True,
    deadline: float | None = None,
) -> list[dict]:
    """
    Politely test extracted/normalized JS API routes or full URLs (GET + Accept: application/json)
    and report endpoints that return 200 OK JSON with sensitive data + pass canary check.
    """
    parsed_js = urlparse(js_url)
    base_origin = f"{parsed_js.scheme}://{parsed_js.netloc}"

    normalized = normalize_parameterized_routes(routes)
    concrete = [
        r
        for r in normalized
        if not any(pub in r.lower() for pub in PUBLIC_PRELOGIN_PATHS)
    ]
    findings = []
    ai_checks_done = 0
    for route in concrete[:8]:
        if deadline and time.monotonic() > deadline:
            break
        target_url = route if route.startswith(("http://", "https://")) else base_origin + route
        if not policy.in_scope(target_url):
            continue
        parsed_target = urlparse(target_url)
        target_origin = f"{parsed_target.scheme}://{parsed_target.netloc}"
        target_path = parsed_target.path or "/"
        if target_path.rstrip("/").lower().endswith(_HEALTH_ENDPOINT_SUFFIXES):
            continue

        r, _ = http_get(target_url, extra_headers={"Accept": "application/json"}, max_bytes=30_000)
        if r is None or r.status_code != 200:
            continue
        ct = r.headers.get("Content-Type", "").lower()
        body = getattr(r, "_nova_body", b"").decode("utf-8", "ignore").strip()
        if len(body) < 40 or "html" in ct or body[:1] not in ("{", "["):
            continue
        body_l = body.lower()
        if any(err in body_l for err in API_ERROR_MARKERS):
            continue

        # Double-tap canary on the same API prefix before checking markers / invoking AI.
        parent = target_path.rsplit("/", 1)[0] or "/api"
        rc, _ = http_get(
            f"{target_origin}{parent}/nova-canary-{random.randint(10000, 99999)}",
            extra_headers={"Accept": "application/json"},
            max_bytes=8000,
        )
        if rc is not None and rc.status_code == 200:
            c_body = getattr(rc, "_nova_body", b"").decode("utf-8", "ignore").strip()
            if c_body[:1] in ("{", "[") and abs(len(c_body) - len(body)) < 80:
                continue

        if _is_public_guest_jwt(body) and not _has_real_sensitive_json_data(body, ignore_token_keys=True):
            continue
        if is_public_blockchain_or_ticker_json(body, target_url):
            continue

        ev_note = f"Unauthenticated 200 OK JSON on route {target_path} (from {parsed_js.path or '/'})"
        if any(sens in body_l for sens in API_SENSITIVE_MARKERS):
            if not _has_real_sensitive_json_data(body):
                continue
        else:
            if allow_ai_inspect and ai_checks_done < 2 and any(kw in target_url.lower() for kw in HIGH_SIGNAL_ROUTE_KW):
                ai_checks_done += 1
                is_sens, ai_summary = ai_classify_json_response(target_url, body[:800])
                if not is_sens:
                    continue
                ev_note = f"{ev_note} | {ai_summary}"
            else:
                continue

        findings.append(
            {
                "type": "unauth-api",
                "url": target_url,
                "host": parsed_target.netloc.lower(),
                "severity_hint": "high",
                "confidence": "strong",
                "evidence": ev_note[:240],
                "request_evidence": f"GET {target_path} HTTP/1.1\nHost: {parsed_target.netloc}\nAccept: application/json",
                "response_evidence": _format_resp_evidence(r, _redact_body_secrets(body[:800])),
                "next": "Verifikasi di browser incognito bahwa data JSON yang dikembalikan adalah data sensitif/internal tanpa login.",
            }
        )
        break
    return findings


STATIC_ASSET_EXTS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
    ".css", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3",
)
SENSITIVE_CLOUD_KEYS = (
    "user", "account", "token", "secret", "pass", "admin", "customer",
    "wallet", "key", "order", "payment", "session", "email", "private",
    "cred", "auth", "internal", "config", "backup", "dump", "invoice",
    "kyc", ".env", ".sql", ".bak", ".pem", ".csv",
)
BRAND_STOPWORDS = {
    "mbb", "bbp", "public", "bounty", "bug", "og", "og1", "corp", "inc",
    "com", "net", "org", "app", "api", "web", "dev", "prod", "stg",
    "test", "stage", "staging", "cloud", "cdn", "static", "assets",
    "media", "www", "http", "https",
}


def _extract_brand_tokens(
    js_url: str, program: str = "", policy: ProgramPolicy | None = None
) -> set[str]:
    """Collect normalized brand tokens from program name, policy domains, and host."""
    raw_sources = [program, urlparse(js_url).netloc]
    if policy:
        raw_sources.extend(policy.includes)
        raw_sources.extend(sorted(policy.exact_includes))
    tokens: set[str] = set()
    for src in raw_sources:
        for tok in re.split(r"[^a-z0-9]+", str(src).lower()):
            if len(tok) >= 3 and tok not in BRAND_STOPWORDS:
                tokens.add(tok)
    return tokens


def _inspect_bucket_keys(xml_body: str) -> tuple[bool, bool]:
    """Return (has_non_static_file, has_sensitive_key) from S3/GCS/Azure XML listings."""
    keys = re.findall(r"<Key>([^<]+)</Key>", xml_body, re.IGNORECASE)
    if "<EnumerationResults" in xml_body:
        keys.extend(re.findall(r"<Name>([^<]+)</Name>", xml_body, re.IGNORECASE))
    files = [k.strip() for k in keys if k.strip() and not k.strip().endswith("/")]
    if not files:
        return False, False
    has_sensitive = any(marker in f.lower() for f in files for marker in SENSITIVE_CLOUD_KEYS)
    has_non_static = any(not f.lower().endswith(STATIC_ASSET_EXTS) for f in files)
    return has_non_static, has_sensitive


_VENDOR_CDN_MARKERS = ("kochava", "conduit", "crowdriff")


def _is_first_party_cloud(
    resource_name: str, brand_tokens: set[str], has_sensitive: bool = False
) -> bool:
    """Allow exposure if resource name matches target brand tokens or holds sensitive first-party keys."""
    res_l = resource_name.lower()
    if any(v in res_l for v in _VENDOR_CDN_MARKERS):
        return bool(brand_tokens and any(tok in res_l for tok in brand_tokens) and has_sensitive)
    if has_sensitive or not brand_tokens:
        return True
    return any(tok in res_l for tok in brand_tokens)


def verify_cloud_assets(
    js_url: str,
    js_text: str,
    program: str = "",
    policy: ProgramPolicy | None = None,
) -> list[dict]:
    """
    Verify AWS S3, Firebase Realtime DB, GCS, and Azure Blob references inside JS
    for unclaimed NoSuchBucket takeover or first-party sensitive public exposure.
    """
    cloud = extract_cloud_urls(js_text)
    findings: list[dict] = []
    parsed_js = urlparse(js_url)
    brand_tokens = _extract_brand_tokens(js_url, program=program, policy=policy)

    for s3_url in cloud.get("s3_urls", [])[:5]:
        r, _ = http_get(s3_url, max_bytes=16_000)
        if r is None:
            continue
        body = getattr(r, "_nova_body", b"").decode("utf-8", "ignore")
        s3_host = urlparse(s3_url).netloc
        bucket_name = s3_host.split(".s3")[0]
        pos = js_text.lower().find(bucket_name.lower())
        code_ctx = js_text[max(0, pos - 100) : pos + 160].replace("\n", " ").strip() if pos != -1 else ""
        ctx_line = f"\n\nJS Reference Context: ...{code_ctx}..." if code_ctx else ""
        if "<Code>NoSuchBucket</Code>" in body:
            findings.append(
                {
                    "type": "cloud-takeover",
                    "url": s3_url,
                    "host": parsed_js.netloc.lower(),
                    "severity_hint": "high",
                    "confidence": "strong",
                    "evidence": f"Unclaimed S3 bucket ({s3_host} -> NoSuchBucket) referenced in {js_url}",
                    "request_evidence": f"GET / HTTP/1.1\nHost: {s3_host}\nReferer: {js_url}",
                    "response_evidence": _format_resp_evidence(r, body[:600]) + ctx_line,
                    "next": "Verifikasi konteks referensi bucket S3 pada kode JS & cek policy program.",
                }
            )
        elif r.status_code == 200 and "<ListBucketResult" in body and "<Contents>" in body:
            has_non_static, has_sensitive = _inspect_bucket_keys(body)
            if not has_non_static or not _is_first_party_cloud(bucket_name, brand_tokens, has_sensitive):
                continue
            findings.append(
                {
                    "type": "cloud-exposure",
                    "url": s3_url,
                    "host": parsed_js.netloc.lower(),
                    "severity_hint": "high",
                    "confidence": "strong",
                    "evidence": f"Publicly listable S3 bucket ({s3_host}) referenced in {js_url}",
                    "request_evidence": f"GET / HTTP/1.1\nHost: {s3_host}\nReferer: {js_url}",
                    "response_evidence": _format_resp_evidence(r, body[:700]) + ctx_line,
                    "next": "Periksa apakah file di dalam bucket milik perusahaan & berisi data internal/sensitif.",
                }
            )

    for fb_url in cloud.get("firebase_urls", [])[:4]:
        probe_u = f"{fb_url.rstrip('/')}/.json?shallow=true"
        r, _ = http_get(probe_u, extra_headers={"Accept": "application/json"}, max_bytes=16_000)
        if r is None or r.status_code != 200:
            continue
        body = getattr(r, "_nova_body", b"").decode("utf-8", "ignore").strip()
        if (
            body.startswith("{")
            and len(body) > 10
            and "permission denied" not in body.lower()
            and '"error"' not in body.lower()
        ):
            fb_host = urlparse(fb_url).netloc
            body_l = body.lower()
            has_sensitive = any(marker in body_l for marker in SENSITIVE_CLOUD_KEYS)
            is_static_feed = any(
                m in fb_host.lower()
                for m in ("static", "public", "pricingfeed", "marketing", "app-config", "remote-config")
            )
            try:
                fb_obj = json.loads(body)
                if isinstance(fb_obj, dict) and fb_obj:
                    benign_flags = {"remote_config", "flags", "feature_flags", "config", "public", "version", "eu", "row", "n8n"}
                    if set(str(k).lower() for k in fb_obj) <= benign_flags and not has_sensitive:
                        continue
            except Exception:
                pass
            if is_static_feed and not has_sensitive:
                continue
            if not _is_first_party_cloud(fb_host, brand_tokens, has_sensitive):
                continue
            findings.append(
                {
                    "type": "cloud-exposure",
                    "url": probe_u,
                    "host": parsed_js.netloc.lower(),
                    "severity_hint": "high",
                    "confidence": "strong",
                    "evidence": f"Open Firebase Realtime DB ({fb_host}/.json) referenced in {js_url}",
                    "request_evidence": f"GET /.json?shallow=true HTTP/1.1\nHost: {fb_host}",
                    "response_evidence": _format_resp_evidence(r, body[:700]),
                    "next": "Database Firebase mengizinkan pembacaan JSON tanpa autentikasi; konfirmasi sensitivitas datanya.",
                }
            )

    for gcs_url in cloud.get("gcs_urls", [])[:4]:
        r, _ = http_get(gcs_url, max_bytes=16_000)
        if r is None or r.status_code != 200:
            continue
        body = getattr(r, "_nova_body", b"").decode("utf-8", "ignore")
        if "<ListBucketResult" in body and "<Contents>" in body:
            gcs_bucket = urlparse(gcs_url).path.strip("/").split("/")[0]
            has_non_static, has_sensitive = _inspect_bucket_keys(body)
            if not has_non_static or not _is_first_party_cloud(gcs_bucket, brand_tokens, has_sensitive):
                continue
            findings.append(
                {
                    "type": "cloud-exposure",
                    "url": gcs_url,
                    "host": parsed_js.netloc.lower(),
                    "severity_hint": "high",
                    "confidence": "strong",
                    "evidence": f"Publicly listable GCS bucket ({gcs_url}) referenced in {js_url}",
                    "request_evidence": f"GET {urlparse(gcs_url).path or '/'} HTTP/1.1\nHost: storage.googleapis.com",
                    "response_evidence": _format_resp_evidence(r, body[:700]),
                    "next": "Periksa sensitivitas objek di dalam bucket Google Cloud Storage.",
                }
            )

    for az_url in cloud.get("azure_urls", [])[:4]:
        r, _ = http_get(az_url, max_bytes=16_000)
        if r is None or r.status_code != 200:
            continue
        body = getattr(r, "_nova_body", b"").decode("utf-8", "ignore")
        if "<EnumerationResults" in body and "<Blob>" in body:
            az_parsed = urlparse(az_url)
            has_non_static, has_sensitive = _inspect_bucket_keys(body)
            if not has_non_static or not _is_first_party_cloud(
                f"{az_parsed.netloc}{az_parsed.path}", brand_tokens, has_sensitive
            ):
                continue
            findings.append(
                {
                    "type": "cloud-exposure",
                    "url": az_url,
                    "host": parsed_js.netloc.lower(),
                    "severity_hint": "high",
                    "confidence": "strong",
                    "evidence": f"Publicly listable Azure Blob container ({az_parsed.netloc}{az_parsed.path}) in {js_url}",
                    "request_evidence": f"GET {az_parsed.path}?{az_parsed.query} HTTP/1.1\nHost: {az_parsed.netloc}",
                    "response_evidence": _format_resp_evidence(r, body[:700]),
                    "next": "Periksa sensitivitas blob publik pada container Azure Storage.",
                }
            )

    for sp_url in cloud.get("do_spaces_urls", [])[:4]:
        r, _ = http_get(sp_url, max_bytes=16_000)
        if r is None:
            continue
        body = getattr(r, "_nova_body", b"").decode("utf-8", "ignore")
        sp_host = urlparse(sp_url).netloc
        sp_bucket = sp_host.split(".")[0]
        if r.status_code == 200 and "<ListBucketResult" in body and "<Contents>" in body:
            has_non_static, has_sensitive = _inspect_bucket_keys(body)
            if not has_non_static or not _is_first_party_cloud(sp_bucket, brand_tokens, has_sensitive):
                continue
            findings.append(
                {
                    "type": "cloud-exposure",
                    "url": sp_url,
                    "host": parsed_js.netloc.lower(),
                    "severity_hint": "high",
                    "confidence": "strong",
                    "evidence": f"Publicly listable DigitalOcean Spaces bucket ({sp_host}) referenced in {js_url}",
                    "request_evidence": f"GET / HTTP/1.1\nHost: {sp_host}\nReferer: {js_url}",
                    "response_evidence": _format_resp_evidence(r, body[:700]),
                    "next": "Periksa sensitivitas file di dalam bucket DigitalOcean Spaces.",
                }
            )

    for fbs_url in cloud.get("firebase_storage_urls", [])[:4]:
        r, _ = http_get(fbs_url, extra_headers={"Accept": "application/json"}, max_bytes=16_000)
        if r is None or r.status_code != 200:
            continue
        body = getattr(r, "_nova_body", b"").decode("utf-8", "ignore").strip()
        if not body.startswith("{") or '"items"' not in body:
            continue
        try:
            items = (json.loads(body).get("items") or [])
        except Exception:
            continue
        names = [str(it.get("name") or "").strip() for it in items if isinstance(it, dict) and it.get("name")]
        if not names:
            continue
        has_sensitive = any(marker in n.lower() for n in names for marker in SENSITIVE_CLOUD_KEYS)
        has_non_static = any(not n.lower().endswith(STATIC_ASSET_EXTS) for n in names)
        bucket_id = fbs_url.split("/v0/b/", 1)[-1].split("/", 1)[0]
        if not has_non_static or not _is_first_party_cloud(bucket_id, brand_tokens, has_sensitive):
            continue
        findings.append(
            {
                "type": "cloud-exposure",
                "url": fbs_url,
                "host": parsed_js.netloc.lower(),
                "severity_hint": "high",
                "confidence": "strong",
                "evidence": f"Publicly listable Firebase Cloud Storage bucket ({bucket_id}) referenced in {js_url}",
                "request_evidence": f"GET /v0/b/{bucket_id}/o?maxResults=25 HTTP/1.1\nHost: firebasestorage.googleapis.com",
                "response_evidence": _format_resp_evidence(r, body[:700]),
                "next": "Periksa sensitivitas file pengguna/internal di Firebase Cloud Storage.",
            }
        )

    findings.extend(verify_supabase_rls(js_url, js_text))
    return findings


_SUPABASE_SENSITIVE_TABLES = (
    "users", "user", "profiles", "customers", "accounts", "orders", "payments",
    "invoices", "api_keys", "apikeys", "tokens", "audit_logs", "tenants",
    "organizations", "employees", "sessions", "secrets", "tickets", "messages",
    "leads", "members", "wallets", "transactions", "billing", "kyc",
)


def verify_supabase_rls(js_url: str, js_text: str) -> list[dict]:
    """Read-only check for Supabase PostgREST tables exposed without Row Level Security using embedded anon JWT."""
    configs = extract_supabase_configs(js_text)
    if not configs:
        return []
    findings: list[dict] = []
    parsed_js = urlparse(js_url)

    for supa_base, anon_jwt in configs[:2]:
        hdrs = {
            "apikey": anon_jwt,
            "Authorization": f"Bearer {anon_jwt}",
            "Accept": "application/json",
        }
        spec_url = f"{supa_base}/rest/v1/"
        r, _ = http_get(spec_url, extra_headers=hdrs, max_bytes=120_000)
        if r is None or r.status_code != 200:
            continue
        body = getattr(r, "_nova_body", b"").decode("utf-8", "ignore").strip()
        if not body.startswith("{") or '"paths"' not in body:
            continue
        try:
            paths_obj = (json.loads(body).get("paths") or {})
        except Exception:
            continue
        if not isinstance(paths_obj, dict):
            continue

        sens_tables: list[str] = []
        for raw_p, methods in paths_obj.items():
            if not isinstance(raw_p, str) or not raw_p.startswith("/") or raw_p == "/" or raw_p.startswith("/rpc/"):
                continue
            if isinstance(methods, dict) and "get" not in {k.lower() for k in methods}:
                continue
            tname = raw_p.strip("/")
            tl = tname.lower()
            if any(st == tl or st in tl for st in _SUPABASE_SENSITIVE_TABLES):
                sens_tables.append(tname)

        supa_host = urlparse(supa_base).netloc.lower()
        for tname in sens_tables[:3]:
            row_url = f"{supa_base}/rest/v1/{tname}?select=*&limit=3"
            tr, _ = http_get(row_url, extra_headers=hdrs, max_bytes=30_000)
            if tr is None or tr.status_code != 200:
                continue
            tbody = getattr(tr, "_nova_body", b"").decode("utf-8", "ignore").strip()
            if not tbody.startswith("[") or len(tbody) < 20 or tbody == "[]":
                continue
            if is_public_blockchain_or_ticker_json(tbody, row_url):
                continue
            if not _has_real_sensitive_json_data(tbody):
                continue
            redacted_jwt = redact(anon_jwt, 6)
            findings.append(
                {
                    "type": "unauth-api",
                    "url": row_url,
                    "host": parsed_js.netloc.lower(),
                    "severity_hint": "high",
                    "confidence": "strong",
                    "evidence": f"Supabase PostgREST table '{tname}' on {supa_host} returns sensitive rows via public anon key (missing RLS)",
                    "request_evidence": (
                        f"GET /rest/v1/{tname}?select=*&limit=3 HTTP/1.1\n"
                        f"Host: {supa_host}\napikey: {redacted_jwt}\nAuthorization: Bearer {redacted_jwt}"
                    ),
                    "response_evidence": _format_resp_evidence(tr, _redact_body_secrets(tbody[:800])),
                    "next": "Verifikasi apakah tabel Supabase tersebut berisi data PII/internal user tanpa autentikasi (RLS misconfiguration).",
                }
            )
            break
    return findings


OPENAPI_SPEC_PATHS = (
    "/v3/api-docs",
    "/v3/api-docs/swagger-config",
    "/v2/api-docs",
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/swagger-config.json",
    "/openapi.json",
    "/api/swagger.json",
    "/api-docs",
    "/api/openapi.json",
    "/api/v1/openapi.json",
    "/docs/openapi.json",
    "/swagger/doc.json",
)
ROBOTS_SIGNAL_KW = (
    "api", "admin", "internal", "config", "debug", "swagger", "graphql",
    "metrics", "actuator", "export", "private", "backup", "secret", "users", "billing",
)
WAYBACK_KEEP_RE = re.compile(
    r"(?:\.js(?:\?|$)|/api/|/v[1-9][0-9]?/|/graphql|/swagger|/openapi|/actuator|/\.env|appsettings\.json|docker-compose)",
    re.IGNORECASE,
)


def extract_robots_paths(base_url: str, policy: ProgramPolicy) -> list[str]:
    """Fetch robots.txt and return up to 6 high-signal Disallow paths."""
    r, _ = http_get(base_url.rstrip("/") + "/robots.txt", max_bytes=12_000)
    if r is None or r.status_code != 200:
        return []
    ct = r.headers.get("Content-Type", "").lower()
    body = getattr(r, "_nova_body", b"").decode("utf-8", "ignore")
    if "html" in ct or body.lstrip()[:1] == "<":
        return []
    found: list[str] = []
    seen: set[str] = set()
    for m in re.finditer(r"(?im)^\s*disallow\s*:\s*(/[^\s#?]*)", body):
        path = m.group(1).rstrip("*").strip()
        if len(path) < 3 or path in seen or not any(kw in path.lower() for kw in ROBOTS_SIGNAL_KW):
            continue
        if policy.in_scope(base_url.rstrip("/") + path):
            seen.add(path)
            found.append(path)
            if len(found) >= 6:
                break
    return found


def fetch_wayback_high_signal_urls(roots: list[str], policy: ProgramPolicy) -> tuple[list[str], list[str]]:
    """Query Wayback CDX API for historical in-scope JS bundles and high-signal API/config URLs."""
    js_urls: list[str] = []
    api_urls: list[str] = []
    seen_js: set[str] = set()
    seen_api: set[str] = set()

    for root in roots[:2]:
        cdx_url = (
            f"https://web.archive.org/cdx/search/cdx?url=*.{root}/*"
            "&output=json&fl=original&collapse=urlkey&filter=statuscode:200&limit=300"
        )
        r, _ = http_get(cdx_url, extra_headers={"Accept": "application/json"}, max_bytes=120_000)
        if r is None or r.status_code != 200:
            continue
        body = getattr(r, "_nova_body", b"").decode("utf-8", "ignore").strip()
        if not body.startswith("["):
            continue
        try:
            rows = json.loads(body)
        except Exception:
            continue
        for row in rows[1:] if isinstance(rows, list) else []:
            u = str(row[0]).strip() if isinstance(row, list) and row else ""
            if not u or not WAYBACK_KEEP_RE.search(u) or not policy.in_scope(u):
                continue
            path_l = urlparse(u).path.lower()
            if path_l.endswith(".js") or path_l.endswith(".mjs"):
                if not is_vendor_js(u) and u not in seen_js and len(js_urls) < 20:
                    seen_js.add(u)
                    js_urls.append(u)
            elif u not in seen_api and len(api_urls) < 15:
                seen_api.add(u)
                api_urls.append(u)
    return js_urls, api_urls


def check_openapi_routes(base_url: str, policy: ProgramPolicy) -> list[dict]:
    """Read exposed OpenAPI JSON specs (following swagger-config URLs) and verify unauthenticated GET routes."""
    spec_queue = [base_url.rstrip("/") + p for p in OPENAPI_SPEC_PATHS]
    seen_specs: set[str] = set()
    followed_configs = 0

    while spec_queue:
        spec_url = spec_queue.pop(0)
        if spec_url in seen_specs or not policy.in_scope(spec_url):
            continue
        seen_specs.add(spec_url)
        r, _ = http_get(spec_url, extra_headers={"Accept": "application/json"}, max_bytes=250_000)
        if r is None or r.status_code != 200:
            continue
        body = getattr(r, "_nova_body", b"").decode("utf-8", "ignore").strip()
        if not body.startswith("{"):
            continue
        try:
            spec = json.loads(body)
        except Exception:
            continue
        if not isinstance(spec, dict):
            continue

        # Follow Springdoc / Swagger-UI swagger-config manifests pointing to actual OpenAPI docs.
        if '"paths"' not in body and followed_configs < 2:
            cfg_urls: list[str] = []
            if isinstance(spec.get("url"), str) and spec["url"].strip():
                cfg_urls.append(spec["url"].strip())
            if isinstance(spec.get("urls"), list):
                for item in spec["urls"][:3]:
                    if isinstance(item, dict) and isinstance(item.get("url"), str) and item["url"].strip():
                        cfg_urls.append(item["url"].strip())
            if cfg_urls:
                followed_configs += 1
                for cu in cfg_urls[:2]:
                    resolved = urljoin(base_url.rstrip("/") + "/", cu)
                    if resolved not in seen_specs and policy.in_scope(resolved):
                        spec_queue.insert(0, resolved)
                continue

        if '"paths"' not in body and '"swagger"' not in body and '"openapi"' not in body:
            continue
        paths_obj = spec.get("paths") or {}
        if not isinstance(paths_obj, dict) or not paths_obj:
            continue
        get_routes = [
            p
            for p, methods in paths_obj.items()
            if isinstance(p, str)
            and p.startswith("/")
            and isinstance(methods, dict)
            and "get" in {k.lower() for k in methods}
        ]
        if get_routes:
            return verify_extracted_routes(spec_url, get_routes[:20], policy)
    return []


MAX_AI_JS_HUNTS = 8
_VERIFIED_BACKEND_SECRET_RE = re.compile(
    r"(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"glpat-[A-Za-z0-9\-_]{20,}|xox[bp]-[A-Za-z0-9\-]{16,}|[sr]k_live_[A-Za-z0-9]{16,}|"
    r"SG\.[A-Za-z0-9_\-]{12,}\.[A-Za-z0-9_\-]{16,}|"
    r"(?:sk-proj-|sk-ant-api03-|gsk_|hf_|npm_|shpat_|shpss_|lin_api_|hvs\.|dapi|pscale_tkn_|vcp_|"
    r"dop_v1_|PMAK-|pat-(?:na1|eu1)-|ntn_|figd_|ATATT3xFfGF0)[A-Za-z0-9_\-=]{12,}|"
    r"pat[A-Za-z0-9]{14}\.[a-f0-9]{64}|"
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|"
    r"(?i:postgres(?:ql)?|mongodb(?:\+srv)?|redis|mysql)://[^:\s'\"]+:[^@\s'\"]{4,}@[^\s'\"]+)"
)


def _build_ai_secret_finding(js_url: str, js_body: str, sec_name: str, val: str) -> dict | None:
    """Validate an AI-spotted secret literally exists in the bundle and passes entropy/FP/status checks."""
    if not val or len(val) < 16 or val not in js_body or not _has_real_entropy(val):
        return None
    idx = js_body.find(val)
    raw_ctx = js_body[max(0, idx - 100) : idx + len(val) + 100]
    wide_ctx = js_body[max(0, idx - 300) : idx + len(val) + 1200] + " " + js_url
    if is_public_client_key(sec_name, val, wide_ctx) or any(hint in raw_ctx.lower() for hint in FP_CONTEXT_HINTS):
        return None
    cred_status, cred_proof = verify_credential_status(sec_name, val)
    if cred_status == "revoked":
        return None
    if cred_status != "active" and not _VERIFIED_BACKEND_SECRET_RE.search(val):
        return None
    confidence = "verified-live" if cred_status == "active" else "strong"
    ev_suffix = f" [VERIFIED ACTIVE: {cred_proof}]" if cred_status == "active" else ""
    resp_suffix = f"\n\n[Read-only identity verification]: {cred_proof}" if cred_status == "active" else ""
    parsed = urlparse(js_url)
    redacted = redact(val, 5)
    safe_snippet = raw_ctx.replace(val, redacted).replace("\n", " ").strip()[:300]
    return {
        "type": "js-secret",
        "url": js_url,
        "host": parsed.netloc.lower(),
        "severity_hint": "critical",
        "confidence": confidence,
        "evidence": f"{sec_name} (AI-hunter): {redacted}{ev_suffix}"[:260],
        "request_evidence": f"GET {parsed.path or '/'} HTTP/1.1\nHost: {parsed.netloc}",
        "response_evidence": f"HTTP/1.1 200 OK\nContent-Type: application/javascript\n\n... {safe_snippet} ...{resp_suffix}",
        "next": "Verifikasi validitas token secara pasif (jangan eksekusi write/destruct), cek scope program sebelum report.",
    }


def _fetch_and_analyze_js(
    js_targets: list[tuple[str, bool]],
    policy: ProgramPolicy,
    js_state: dict,
    run_diff: bool = True,
    program: str = "",
    out_subs: set[str] | None = None,
    deadline: float | None = None,
    max_ai_hunts: int = MAX_AI_JS_HUNTS,
) -> list[dict]:
    """Fetch unique in-scope non-vendor JS bundles (plus lazy chunks) and verify secrets, cloud assets, sourcemaps, and routes."""
    findings = []
    seen_urls: set[str] = set()
    queue = list(js_targets)
    lazy_enqueued = 0
    fetched = 0
    hidden_maps_checked = 0
    ai_hunts_done = 0
    scope_roots = _query_root_roots(policy)

    while queue:
        js_url, is_interesting = queue.pop(0)
        if deadline and time.monotonic() > deadline:
            break
        if fetched >= MAX_JS_FETCH:
            break
        js_url = js_url.strip()
        if not js_url or js_url in seen_urls:
            continue
        seen_urls.add(js_url)
        if not policy.in_scope(js_url) or is_vendor_js(js_url):
            continue

        fetched += 1
        r, _ = http_get(js_url, max_bytes=1_800_000)
        if r is None or r.status_code != 200:
            continue
        body = getattr(r, "_nova_body", b"").decode("utf-8", "ignore")
        if len(body) < 40:
            continue
        ct_js = (r.headers.get("Content-Type") or "").lower()
        if "text/html" in ct_js or body.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
            continue

        findings.extend(scan_js_secrets(body, js_url, verify_live=True))
        findings.extend(verify_cloud_assets(js_url, body, program=program, policy=policy))

        chunk_urls, manifest_routes = extract_manifest_and_chunk_urls(body, js_url)
        for cu in chunk_urls:
            if lazy_enqueued >= 20:
                break
            if cu not in seen_urls and policy.in_scope(cu) and not is_vendor_js(cu):
                queue.append((cu, True))
                lazy_enqueued += 1

        det_subs, det_api_urls = extract_in_scope_hosts_and_urls(body, scope_roots)
        if out_subs is not None:
            for sub in det_subs:
                if policy.in_scope(sub):
                    out_subs.add(sub)

        if run_diff:
            ckey = canonical_js_key(js_url)
            needs_v47_js_audit = not bool((js_state.get(ckey) or {}).get("v47_js_audited"))
            needs_v48_js_audit = not bool((js_state.get(ckey) or {}).get("v48_js_audited"))
            needs_v50_js_audit = not bool((js_state.get(ckey) or {}).get("v50_js_audited"))
            entry, diff_finding = diff_js_bundle(js_url, body, js_state, is_interesting)
            is_unseen = bool(entry and entry.get("_unseen_hash"))
            candidate_routes = list(
                (diff_finding.get("added_routes") if diff_finding else None)
                or (entry.get("_added_routes") if entry else None)
                or []
            )
            if (needs_v47_js_audit or needs_v48_js_audit or needs_v50_js_audit) and not candidate_routes and entry:
                stored_routes = entry.get("routes") or []
                candidate_routes = [
                    r
                    for r in stored_routes
                    if ":" in r or "{" in r or any(kw in r.lower() for kw in HIGH_SIGNAL_ROUTE_KW)
                ][:10]
            if program and diff_finding and diff_finding.get("added_routes"):
                _record_hot_surface(program, new_routes=diff_finding["added_routes"])
            for mr in manifest_routes:
                if mr not in candidate_routes:
                    candidate_routes.append(mr)
            for u in det_api_urls:
                if u not in candidate_routes:
                    candidate_routes.append(u)

            sm_url = (
                (diff_finding.get("sourcemap_url") if diff_finding else None)
                or (entry.get("_sourcemap_url") if entry else None)
            )
            if entry is not None:
                entry["v47_js_audited"] = True
                entry["v48_js_audited"] = True
                entry["v50_js_audited"] = True
                js_state[ckey] = entry

            if is_unseen or diff_finding is not None or needs_v47_js_audit or needs_v48_js_audit or needs_v50_js_audit:
                if ai_hunts_done < max_ai_hunts and (not deadline or time.monotonic() <= deadline - 14.0):
                    snippets = extract_high_signal_snippets(body)
                    if is_interesting or snippets:
                        ai_hunts_done += 1
                        hunt = ai_hunt_js_bundle(
                            js_url,
                            snippets or body[:3000],
                            program=program,
                            scope_roots=scope_roots,
                        )
                        for ep in hunt.get("endpoints", []):
                            if ep not in candidate_routes:
                                candidate_routes.append(ep)
                        if out_subs is not None:
                            for sub in hunt.get("subdomains", []):
                                if policy.in_scope(sub):
                                    out_subs.add(sub)
                        for sec in hunt.get("secrets", []):
                            sec_hit = _build_ai_secret_finding(
                                js_url, body, sec.get("name", "AI Secret"), sec.get("value", "")
                            )
                            if sec_hit:
                                findings.append(sec_hit)

                if candidate_routes and (not deadline or time.monotonic() <= deadline - 6.0):
                    findings.extend(verify_extracted_routes(js_url, candidate_routes, policy, deadline=deadline))

                if not sm_url and hidden_maps_checked < 12:
                    lower_js = js_url.lower()
                    if any(k in lower_js for k in ("main", "app", "index", "bundle", "client")):
                        sm_url = js_url.split("?", 1)[0] + ".map"
                        hidden_maps_checked += 1

                if sm_url and policy.in_scope(sm_url) and (not deadline or time.monotonic() <= deadline - 8.0):
                    sm_resp, _ = http_get(sm_url, max_bytes=6_000_000)
                    if sm_resp is not None and sm_resp.status_code == 200:
                        sm_body = getattr(sm_resp, "_nova_body", b"").decode("utf-8", "ignore")
                        if ('"mappings"' in sm_body or '"sources"' in sm_body) and not sm_body.lstrip().startswith("<"):
                            sm_code = extract_first_party_sourcemap_code(sm_body)
                            findings.extend(scan_js_secrets(sm_code, sm_url, verify_live=True))
                            findings.extend(verify_cloud_assets(sm_url, sm_code, program=program, policy=policy))
                            sm_brand_tokens = _extract_brand_tokens(sm_url, program=program, policy=policy)
                            sm_npm_cands = extract_npm_package_candidates(
                                sourcemap_body=sm_body, brand_tokens=sm_brand_tokens
                            )
                            if sm_npm_cands and (not deadline or time.monotonic() <= deadline - 6.0):
                                findings.extend(
                                    verify_dependency_confusion(
                                        sm_url, sm_npm_cands, source_kind="sourcemap", deadline=deadline
                                    )
                                )
                            sm_subs, sm_urls = extract_in_scope_hosts_and_urls(sm_code, scope_roots)
                            if out_subs is not None:
                                for sub in sm_subs:
                                    if policy.in_scope(sub):
                                        out_subs.add(sub)
                            sm_intel = extract_js_intel(sm_code, sm_url)
                            sm_routes = list(sm_intel["routes"])
                            for su in sm_urls:
                                if su not in sm_routes:
                                    sm_routes.append(su)
                            if ai_hunts_done < max_ai_hunts and (not deadline or time.monotonic() <= deadline - 14.0):
                                sm_snippets = extract_high_signal_snippets(sm_code)
                                if sm_snippets:
                                    ai_hunts_done += 1
                                    sm_hunt = ai_hunt_js_bundle(
                                        sm_url,
                                        sm_snippets,
                                        program=program,
                                        scope_roots=scope_roots,
                                    )
                                    for ep in sm_hunt.get("endpoints", []):
                                        if ep not in sm_routes:
                                            sm_routes.append(ep)
                                    if out_subs is not None:
                                        for sub in sm_hunt.get("subdomains", []):
                                            if policy.in_scope(sub):
                                                out_subs.add(sub)
                                    for sec in sm_hunt.get("secrets", []):
                                        sec_hit = _build_ai_secret_finding(
                                            sm_url, sm_code, sec.get("name", "AI Secret"), sec.get("value", "")
                                        )
                                        if sec_hit:
                                            findings.append(sec_hit)
                            if sm_routes and (not deadline or time.monotonic() <= deadline - 6.0):
                                findings.extend(verify_extracted_routes(js_url, sm_routes[:16], policy, deadline=deadline))
    return findings


def cmd_verify(args) -> None:
    """Verify exposures, CORS, GraphQL, JS secrets, AI-predicted endpoints, and takeover on probed hosts."""
    program = args.program
    policy = load_program_policy(program, TARGETS_DIR)
    if not policy.has_targets:
        print(f"[!] targets/{program}.txt kosong. Lewati.")
        return

    out_dir = DATA_DIR / program
    probe_file = Path(args.probe_file) if args.probe_file else out_dir / "probe.jsonl"
    new_file = Path(args.new_file) if args.new_file else out_dir / "new.txt"
    if not probe_file.exists():
        print(f"[!] {probe_file} tidak ada. Jalankan probe dulu.")
        return

    probe_results = []
    for line in probe_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if line:
            try:
                probe_results.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    LIMITER.reset_hosts()
    verify_start = time.monotonic()
    host_stage_deadline = verify_start + min(75.0, VERIFY_BUDGET * 0.45)
    verify_deadline = verify_start + VERIFY_BUDGET
    findings: list[dict] = []
    verified_hosts: set[str] = set()
    js_targets: list[tuple[str, bool]] = []
    ai_host_candidates: list[dict] = []
    host_urls: dict[str, str] = {}

    # Upfront collection guarantees Stage 2 (JS/Sourcemap/Cloud/AI Hunter) runs even if Stage 1 hits its time cap.
    prioritized_probes: list[tuple[int, dict]] = []
    for res in probe_results:
        host = res.get("host", "")
        url = res.get("url")
        if not url or not policy.in_scope(host):
            continue
        status = res.get("http_status")
        interesting = is_interesting_host(host, policy)
        is_catchall = bool(res.get("catchall", False))
        base = f"{urlparse(url).scheme}://{urlparse(url).netloc}"
        host_urls[host] = base
        for js_url in res.get("scripts", []):
            js_targets.append((js_url, interesting))
        if status not in (200, 401, 403) and not (interesting and status in (301, 302, 307, 308, 404, 405)):
            continue
        if not is_catchall and (interesting or status == 200) and len(ai_host_candidates) < 4:
            ai_host_candidates.append(
                {
                    "host": host,
                    "http_status": status,
                    "title": res.get("title") or "",
                    "server": res.get("server") or "",
                    "body_head": (res.get("body") or "")[:240],
                }
            )
        rank = (0 if interesting else 2) + (0 if not is_catchall else 1)
        prioritized_probes.append((rank, res))

    prioritized_probes.sort(key=lambda kv: kv[0])
    probe_results_capped = [res for _, res in prioritized_probes[:200]]

    def _verify_single_host(res: dict):
        host = res.get("host", "")
        url = res.get("url")
        if not url or not policy.in_scope(host) or time.monotonic() > host_stage_deadline:
            return []
        status = res.get("http_status")
        interesting = is_interesting_host(host, policy)
        is_catchall = bool(res.get("catchall", False))
        base = f"{urlparse(url).scheme}://{urlparse(url).netloc}"
        local_findings: list[dict] = []
        local_findings.extend(check_exposures(base, is_catchall))
        if status == 200 and not is_catchall and time.monotonic() <= host_stage_deadline:
            html_body = res.get("body") or ""
            if html_body:
                local_findings.extend(scan_js_secrets(html_body, url, verify_live=True))
                local_findings.extend(verify_cloud_assets(url, html_body, program=program, policy=policy))
            ext_scripts = res.get("external_scripts") or []
            if ext_scripts and time.monotonic() <= host_stage_deadline:
                local_findings.extend(verify_external_scripts(url, ext_scripts, policy, deadline=host_stage_deadline))
            if time.monotonic() <= host_stage_deadline:
                local_findings.extend(
                    check_package_json_dependency_confusion(
                        base, is_catchall, program=program, policy=policy, deadline=host_stage_deadline
                    )
                )
            inline_state = res.get("inline_state") or ""
            if inline_state:
                local_findings.extend(scan_js_secrets(inline_state, url, verify_live=True))
                local_findings.extend(verify_cloud_assets(url, inline_state, program=program, policy=policy))
                _, inline_urls = extract_in_scope_hosts_and_urls(inline_state, _query_root_roots(policy))
                if inline_urls and time.monotonic() <= host_stage_deadline:
                    local_findings.extend(verify_extracted_routes(url, inline_urls, policy))
            if time.monotonic() <= host_stage_deadline:
                local_findings.extend(
                    check_exposed_services(base, host, res.get("title") or "", html_body, is_catchall, interesting)
                )
            f = check_cors(base)
            if f:
                local_findings.append(f)
            f = check_graphql(base, program=program)
            if f:
                local_findings.append(f)
            has_api_doc_hint = any(
                k in (url + " " + (res.get("title") or "") + " " + html_body[:800]).lower()
                for k in ("swagger", "openapi", "api-docs", "rest api")
            )
            if interesting or has_api_doc_hint:
                local_findings.extend(check_openapi_routes(base, policy))
            if interesting and time.monotonic() <= host_stage_deadline:
                r_paths = extract_robots_paths(base, policy)
                if r_paths:
                    local_findings.extend(verify_extracted_routes(base + "/", r_paths, policy))
        elif interesting and status in (301, 302, 307, 308, 401, 403, 404, 405) and not is_catchall and time.monotonic() <= host_stage_deadline:
            local_findings.extend(
                check_exposed_services(base, host, res.get("title") or "", res.get("body") or "", is_catchall, interesting)
            )
            f = check_graphql(base, program=program)
            if f:
                local_findings.append(f)
            local_findings.extend(check_openapi_routes(base, policy))
        verified_hosts.add(host)
        return local_findings

    if probe_results_capped:
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(MAX_CONC, 16)))
        try:
            futs = [ex.submit(_verify_single_host, res) for res in probe_results_capped]
            rem_host_wait = max(2.0, host_stage_deadline - time.monotonic())
            try:
                for fut in concurrent.futures.as_completed(futs, timeout=rem_host_wait):
                    try:
                        findings.extend(fut.result())
                    except Exception:
                        continue
            except concurrent.futures.TimeoutError:
                _mark_executor_timeout()
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

    if ALT_PORT_CAP > 0 and time.monotonic() <= host_stage_deadline:
        alt_interesting: list[str] = []
        alt_nohttp: list[str] = []
        seen_alt: set[str] = set()
        for res in probe_results:
            ah = res.get("host", "")
            if not ah or ah in seen_alt or not policy.in_scope(ah):
                continue
            seen_alt.add(ah)
            ips = res.get("ips") or []
            if res.get("status") == "no-http" and ips and not all(is_private_ip(ip) for ip in ips):
                alt_nohttp.append(ah)
            elif is_interesting_host(ah, policy):
                alt_interesting.append(ah)
        alt_hosts = (alt_interesting + alt_nohttp)[:ALT_PORT_CAP]
        alt_port_map = probe_alt_ports_batch(alt_hosts, policy, deadline=host_stage_deadline)
        for ah in alt_hosts:
            if time.monotonic() > host_stage_deadline:
                break
            for alt_url in alt_port_map.get(ah, []):
                if time.monotonic() > host_stage_deadline:
                    break
                alt_port = urlparse(alt_url).port
                alt_hint = _ALT_PORT_SERVICE_HINTS.get(alt_port, "internal metrics")
                findings.extend(check_exposed_services(alt_url, ah, "", alt_hint, False, True))
                findings.extend(check_exposures(alt_url, False))
                findings.extend(check_openapi_routes(alt_url, policy))

    if ai_host_candidates and time.monotonic() <= verify_deadline:
        ai_paths_map = ai_suggest_host_paths(program, ai_host_candidates)
        for h_name, paths in ai_paths_map.items():
            if time.monotonic() > verify_deadline:
                break
            base_url = host_urls.get(h_name)
            if base_url and paths:
                findings.extend(verify_extracted_routes(base_url + "/", paths, policy))

    # Recover any scripts recorded in hosts.json that were skipped by earlier per-host caps.
    js_state = load_js_state(STATE_DIR, program)
    hosts_snapshot = load_hosts_state(program)
    hosts_snapshot_dirty = False
    for vh in verified_hosts:
        if vh in hosts_snapshot and isinstance(hosts_snapshot[vh], dict):
            if (
                not hosts_snapshot[vh].get("v42_audited")
                or not hosts_snapshot[vh].get("v47_audited")
                or not hosts_snapshot[vh].get("v50_audited")
                or not hosts_snapshot[vh].get("v54_audited")
            ):
                hosts_snapshot[vh]["v42_audited"] = True
                hosts_snapshot[vh]["v47_audited"] = True
                hosts_snapshot[vh]["v50_audited"] = True
                hosts_snapshot[vh]["v54_audited"] = True
                hosts_snapshot_dirty = True
    for h_name, h_info in hosts_snapshot.items():
        if h_name.startswith("_") or not isinstance(h_info, dict):
            continue
        h_interesting = bool(h_info.get("interesting"))
        for s_url in h_info.get("scripts", []):
            if canonical_js_key(s_url) not in js_state:
                js_targets.append((s_url, h_interesting))

    today = today_str()
    if hosts_snapshot.get("_last_wayback_date") != today and time.monotonic() <= verify_deadline - 15:
        wb_js, wb_apis = fetch_wayback_high_signal_urls(_query_root_roots(policy), policy)
        hosts_snapshot["_last_wayback_date"] = today
        hosts_snapshot_dirty = True
        for ju in wb_js:
            js_targets.append((ju, True))
        if wb_apis and time.monotonic() <= verify_deadline:
            findings.extend(verify_extracted_routes(wb_apis[0], wb_apis, policy))
    if hosts_snapshot_dirty:
        save_hosts_state(program, hosts_snapshot)

    if js_state and time.monotonic() <= verify_deadline - 10:
        existing_js_urls = {u for u, _ in js_targets}
        unaudited_js = [
            j_entry
            for j_entry in js_state.values()
            if isinstance(j_entry, dict)
            and not j_entry.get("v50_js_audited")
            and j_entry.get("last_url")
            and j_entry["last_url"] not in existing_js_urls
        ]
        unaudited_js.sort(
            key=lambda je: (
                0 if je.get("sourcemap_url") else 1,
                0 if any(kw in r.lower() for r in je.get("routes", []) for kw in HIGH_SIGNAL_ROUTE_KW) else 1,
                -len(je.get("routes", [])),
            )
        )
        for j_entry in unaudited_js[:14]:
            js_targets.append((j_entry["last_url"], True))

    js_discovered_subs: set[str] = set()
    js_state_dirty = False
    if js_targets and time.monotonic() <= verify_deadline:
        findings.extend(
            _fetch_and_analyze_js(
                js_targets,
                policy,
                js_state,
                run_diff=True,
                program=program,
                out_subs=js_discovered_subs,
                deadline=verify_deadline,
            )
        )
        js_state_dirty = True

    # Retroactive v2.8 sweep: test up to 12 stored JS route inventories per run.
    if js_state and time.monotonic() <= verify_deadline:
        unswept = [
            (k, entry)
            for k, entry in js_state.items()
            if isinstance(entry, dict)
            and not entry.get("v28_swept")
            and entry.get("last_url")
            and entry.get("routes")
        ]
        unswept.sort(
            key=lambda kv: (
                0 if any((":" in r or "{" in r or any(kw in r.lower() for kw in HIGH_SIGNAL_ROUTE_KW)) for r in kv[1].get("routes", [])) else 1,
                -len(kv[1].get("routes", [])),
            )
        )
        for _, entry in unswept[:JS_SWEEP_CAP]:
            if time.monotonic() > verify_deadline:
                break
            entry["v28_swept"] = True
            js_state_dirty = True
            findings.extend(verify_extracted_routes(entry["last_url"], entry.get("routes", [])[:12], policy))

    if js_state_dirty:
        save_js_state(STATE_DIR, program, js_state)

    takeover_pool: set[str] = set()
    if js_discovered_subs:
        known_subs = load_state(program)
        fresh_js_subs = {s for s in js_discovered_subs if s not in known_subs and policy.in_scope(s)}
        if fresh_js_subs:
            save_state(program, known_subs | fresh_js_subs)
            old_q = load_queue(program)
            save_queue(program, old_q | fresh_js_subs)
            takeover_pool |= fresh_js_subs
            print(f"    [+] JS/AI hunter menemukan {len(fresh_js_subs)} subdomain in-scope baru")

    if new_file.exists():
        takeover_pool |= {
            line.strip()
            for line in new_file.read_text(encoding="utf-8", errors="ignore").splitlines()
            if line.strip() and policy.in_scope(line.strip())
        }
    batch_file = out_dir / "probe_batch.txt"
    if batch_file.exists():
        takeover_pool |= {
            line.strip()
            for line in batch_file.read_text(encoding="utf-8", errors="ignore").splitlines()
            if line.strip() and policy.in_scope(line.strip())
        }
    known_all = sorted(load_state(program))
    if known_all:
        slot_idx = int(time.time() // 3600)
        rot_size = int(os.environ.get("NOVA_TAKEOVER_ROT_SIZE", "600"))
        step = min(rot_size, len(known_all))
        rot_offset = (slot_idx * step) % len(known_all)
        rot_slice = (known_all + known_all)[rot_offset : rot_offset + step]
        takeover_pool.update(h for h in rot_slice if policy.in_scope(h))
    cap = int(os.environ.get("NOVA_TAKEOVER_CAP", "2000"))
    sweep = prioritize_hosts(takeover_pool, policy=policy)[:cap] if takeover_pool else []
    print(f"[*] {program}: takeover check (dual-DoH claimable) pada {len(sweep)} host...")
    if sweep:
        takeover_budget = max(15.0, min(45.0, (verify_start + VERIFY_BUDGET + 35.0) - time.monotonic()))
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=32)
        try:
            futs = [ex.submit(check_takeover, h, policy) for h in sweep]
            try:
                for fut in concurrent.futures.as_completed(futs, timeout=takeover_budget):
                    try:
                        f = fut.result()
                        if f:
                            findings.append(f)
                    except Exception:
                        continue
            except concurrent.futures.TimeoutError:
                _mark_executor_timeout()
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

    saved = _persist_findings(program, findings, rebuild=getattr(args, "rebuild", False))
    print(f"[=] {program}: verify selesai ({len(findings)} kandidat, {saved} VALIDATED)")


# ------------------------------------------------------------------- diff

def detect_host_transition(host: str, prev: dict, curr: dict) -> dict | None:
    """Detect meaningful HTTP state changes on previously tracked hosts."""
    old_status = prev.get("http_status")
    new_status = curr.get("http_status")
    if not old_status or not new_status:
        return None

    if old_status in (401, 403, 404, 502, 503) and new_status == 200 and not curr.get("catchall"):
        transition = f"{old_status}->200"
        return {
            "type": "host-change",
            "url": curr["url"],
            "host": host,
            "transition": transition,
            "severity_hint": "medium",
            "confidence": "strong",
            "evidence": f"Status berubah {transition} (title: {curr.get('title') or '-'})",
            "request_evidence": f"GET / HTTP/1.1\nHost: {host}",
            "response_evidence": (
                f"Previous State: HTTP {old_status} (title: {prev.get('title') or '-'})\n"
                f"Current State:  HTTP 200 OK (title: {curr.get('title') or '-'})\n\n"
                f"{(curr.get('body') or '')[:500]}"
            ),
            "next": "Aset yang sebelumnya terbatas/mati kini menjawab 200 OK; cek fitur & kontrol akses manual.",
        }

    old_redir = (prev.get("redirect") or "").lower()
    if (
        old_status in (301, 302, 307, 308)
        and any(tok in old_redir for tok in ("/login", "/signin", "/auth", "/sso"))
        and new_status == 200
        and not curr.get("catchall")
    ):
        transition = f"auth-redirect({old_status})->200"
        return {
            "type": "host-change",
            "url": curr["url"],
            "host": host,
            "transition": transition,
            "severity_hint": "medium",
            "confidence": "strong",
            "evidence": f"Redirect login hilang -> langsung 200 OK (title: {curr.get('title') or '-'})",
            "request_evidence": f"GET / HTTP/1.1\nHost: {host}",
            "response_evidence": (
                f"Previous State: HTTP {old_status} Location: {prev.get('redirect')}\n"
                f"Current State:  HTTP 200 OK (title: {curr.get('title') or '-'})"
            ),
            "next": "Verifikasi di browser incognito apakah halaman internal terekspos tanpa auth.",
        }

    return None


def cmd_diff(args) -> None:
    """Watch tracked hosts for HTTP transitions and JS bundle route/API updates."""
    program = args.program
    policy = load_program_policy(program, TARGETS_DIR)
    hosts_state = load_hosts_state(program)
    if not hosts_state:
        print(f"[=] {program}: belum ada tracked hosts untuk diff.")
        return

    budget = int(getattr(args, "budget", None) or DIFF_BUDGET)
    candidates = [
        (host, info)
        for host, info in hosts_state.items()
        if not host.startswith("_") and isinstance(info, dict) and policy.in_scope(host)
    ]
    def _diff_sort_key(item: tuple[str, dict]):
        info = item[1]
        is_actionable = (not info.get("catchall")) and info.get("http_status") in (200, 401, 403)
        if not info.get("v42_audited"):
            tier = 0 if is_actionable else 4
        elif not info.get("v47_audited"):
            tier = 1 if is_actionable else 4
        elif not info.get("v50_audited"):
            tier = 2 if is_actionable else 4
        elif not info.get("v54_audited"):
            tier = 3 if is_actionable else 4
        else:
            tier = 5
        return (
            tier,
            0 if info.get("interesting") else 1,
            0 if info.get("http_status") in (200, 401, 403) else 2,
            info.get("last_checked", ""),
        )

    candidates.sort(key=_diff_sort_key)
    selected = [h for h, _ in candidates[:budget]]
    if not selected:
        return

    print(f"[*] {program}: diff monitor pada {len(selected)}/{len(hosts_state)} tracked host...")
    LIMITER.reset_hosts()
    diff_deadline = time.monotonic() + 90.0
    probe_dl = diff_deadline - 45.0
    refreshed: list[dict] = []
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=MAX_CONC)
    try:
        futures = [ex.submit(probe_host, h, policy, probe_dl) for h in selected]
        try:
            for fut in concurrent.futures.as_completed(futures, timeout=max(2.0, probe_dl - time.monotonic())):
                try:
                    res = fut.result()
                    if res:
                        refreshed.append(res)
                except Exception:
                    continue
        except concurrent.futures.TimeoutError:
            _mark_executor_timeout()
    finally:
        ex.shutdown(wait=False, cancel_futures=True)

    findings: list[dict] = []
    js_targets: list[tuple[str, bool]] = []
    stamp = now_utc()
    svc_checks_done = 0
    retro_jobs: list[tuple[str, str, str, str, bool]] = []
    retro_alt_hosts: list[str] = []

    WAF_PREV_TITLES = (
        "vercel security checkpoint",
        "firewall triggered",
        "just a moment",
        "attention required",
    )
    for res in refreshed:
        host = res["host"]
        prev = hosts_state.get(host, {})
        if res.get("url") and res.get("http_status"):
            status = res.get("http_status")
            is_catchall = bool(res.get("catchall", False))
            interesting = is_interesting_host(host, policy)
            transition = detect_host_transition(host, prev, res)
            prev_title = (prev.get("title") or "").lower()
            genuine_transition = bool(
                transition and not is_catchall and not any(m in prev_title for m in WAF_PREV_TITLES)
            )
            base = f"{urlparse(res['url']).scheme}://{urlparse(res['url']).netloc}"
            html_body = res.get("body") or ""

            if genuine_transition and time.monotonic() <= diff_deadline - 15.0:
                # Treat genuine -> 200 transitions as verification triggers, not standalone reports.
                findings.extend(check_exposures(base, False))
                cors_hit = check_cors(base)
                if cors_hit:
                    findings.append(cors_hit)
                findings.extend(check_openapi_routes(base, policy))
                if html_body:
                    findings.extend(scan_js_secrets(html_body, res["url"], verify_live=True))
                    findings.extend(verify_cloud_assets(res["url"], html_body, program=program, policy=policy))

            if status == 200 and not is_catchall:
                inline_state = res.get("inline_state") or ""
                if inline_state:
                    findings.extend(scan_js_secrets(inline_state, res["url"], verify_live=True))
                    findings.extend(verify_cloud_assets(res["url"], inline_state, program=program, policy=policy))
                ext_scripts = res.get("external_scripts") or []
                if ext_scripts and time.monotonic() <= diff_deadline - 20.0:
                    findings.extend(
                        verify_external_scripts(res["url"], ext_scripts, policy, deadline=diff_deadline - 18.0)
                    )

            audited_v42_now = bool(prev.get("v42_audited"))
            audited_v47_now = bool(prev.get("v47_audited"))
            audited_v50_now = bool(prev.get("v50_audited"))
            audited_v54_now = bool(prev.get("v54_audited"))
            if genuine_transition:
                audited_v42_now = True
                audited_v47_now = True
                audited_v50_now = True
                audited_v54_now = True
            elif not audited_v54_now:
                if status in (200, 401, 403) and not is_catchall:
                    if len(retro_jobs) < 35 and time.monotonic() <= diff_deadline - 22.0:
                        audited_v42_now = True
                        audited_v47_now = True
                        audited_v50_now = True
                        audited_v54_now = True
                        retro_jobs.append((base, host, res.get("title") or "", html_body, interesting))
                        if interesting:
                            retro_alt_hosts.append(host)
                else:
                    # Non-actionable catchall or redirect/404/5xx hosts must rotate cleanly instead of starving real hosts.
                    audited_v42_now = True
                    audited_v47_now = True
                    audited_v50_now = True
                    audited_v54_now = True
            elif (
                interesting
                and status in (200, 301, 302, 307, 308, 401, 403, 404)
                and not is_catchall
                and svc_checks_done < 20
                and time.monotonic() <= diff_deadline - 22.0
            ):
                svc_checks_done += 1
                findings.extend(
                    check_exposed_services(base, host, res.get("title") or "", html_body, False, interesting)
                )

            entry = {
                "url": res["url"],
                "http_status": status,
                "title": res.get("title") or "",
                "redirect": res.get("redirect") or "",
                "scripts": sorted(set(res.get("scripts", [])))[:30],
                "catchall": is_catchall,
                "interesting": interesting,
                "last_checked": stamp,
            }
            if audited_v42_now:
                entry["v42_audited"] = True
            if audited_v47_now:
                entry["v47_audited"] = True
            if audited_v50_now:
                entry["v50_audited"] = True
            if audited_v54_now:
                entry["v54_audited"] = True
            hosts_state[host] = entry
            for js_url in res.get("scripts", []):
                js_targets.append((js_url, interesting))
        elif host in hosts_state and isinstance(hosts_state[host], dict):
            hosts_state[host]["last_checked"] = stamp
            hosts_state[host]["v42_audited"] = True
            hosts_state[host]["v47_audited"] = True
            hosts_state[host]["v50_audited"] = True
            hosts_state[host]["v54_audited"] = True

    if retro_jobs and time.monotonic() <= diff_deadline - 18.0:
        retro_dl = diff_deadline - 18.0

        def _audit_retro_host(job: tuple[str, str, str, str, bool]) -> list[dict]:
            r_base, r_host, r_title, r_body, r_int = job
            if time.monotonic() > retro_dl:
                return []
            local: list[dict] = []
            local.extend(check_exposures(r_base, False))
            if time.monotonic() > retro_dl:
                return local
            cors_hit = check_cors(r_base)
            if cors_hit:
                local.append(cors_hit)
            if time.monotonic() > retro_dl:
                return local
            local.extend(check_exposed_services(r_base, r_host, r_title, r_body, False, r_int))
            if time.monotonic() > retro_dl:
                return local
            local.extend(check_openapi_routes(r_base, policy))
            if time.monotonic() > retro_dl:
                return local
            gql_f = check_graphql(r_base, program=program)
            if gql_f:
                local.append(gql_f)
            if time.monotonic() <= retro_dl:
                local.extend(
                    check_package_json_dependency_confusion(
                        r_base, False, program=program, policy=policy, deadline=retro_dl
                    )
                )
            return local

        if len(retro_jobs) == 1:
            findings.extend(_audit_retro_host(retro_jobs[0]))
        else:
            rex = concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(retro_jobs)))
            try:
                rfuts = [rex.submit(_audit_retro_host, j) for j in retro_jobs]
                try:
                    for fut in concurrent.futures.as_completed(rfuts, timeout=max(2.0, retro_dl - time.monotonic())):
                        try:
                            findings.extend(fut.result())
                        except Exception:
                            continue
                except concurrent.futures.TimeoutError:
                    _mark_executor_timeout()
            finally:
                rex.shutdown(wait=False, cancel_futures=True)

    # Persist host audit/rotation progress before JS/alt-port stages so timeouts never lose rotation state.
    save_hosts_state(program, hosts_state)

    if retro_alt_hosts and time.monotonic() <= diff_deadline - 15.0:
        retro_alt_map = probe_alt_ports_batch(retro_alt_hosts, policy, deadline=diff_deadline - 15.0)
        for ah in retro_alt_hosts:
            for alt_url in retro_alt_map.get(ah, []):
                if time.monotonic() > diff_deadline - 10.0:
                    break
                alt_port = urlparse(alt_url).port
                alt_hint = _ALT_PORT_SERVICE_HINTS.get(alt_port, "internal metrics")
                findings.extend(check_exposed_services(alt_url, ah, "", alt_hint, False, True))
                findings.extend(check_exposures(alt_url, False))
                findings.extend(check_openapi_routes(alt_url, policy))

    if js_targets and time.monotonic() <= diff_deadline - 8.0:
        js_state = load_js_state(STATE_DIR, program)
        findings.extend(
            _fetch_and_analyze_js(
                js_targets,
                policy,
                js_state,
                run_diff=True,
                program=program,
                deadline=diff_deadline,
                max_ai_hunts=2,
            )
        )
        save_js_state(STATE_DIR, program, js_state)

    saved = _persist_findings(program, findings)
    print(f"[=] {program}: diff selesai ({len(findings)} sinyal, {saved} VALIDATED)")


# ------------------------------------------------------------------- brief

def _record_hot_surface(
    program: str,
    new_hosts: list[str] | tuple[str, ...] = (),
    new_routes: list[str] | tuple[str, ...] = (),
    new_commits: list[str] | tuple[str, ...] = (),
) -> None:
    """Persist bounded daily high-signal new hosts, frontend routes, and security commits for manual hunting."""
    clean_hosts = [h.strip() for h in new_hosts if h and h.strip()][:10]
    clean_routes = [r.strip() for r in new_routes if r and r.strip()][:10]
    clean_commits = [c.strip() for c in new_commits if c and c.strip()][:6]
    if not program or (not clean_hosts and not clean_routes and not clean_commits):
        return
    hs_dir = FINDINGS_DIR / today_str() / "_hot_surface"
    hs_dir.mkdir(parents=True, exist_ok=True)
    hs_file = hs_dir / f"{program}.json"
    data = {"hosts": [], "routes": [], "commits": []}
    if hs_file.exists():
        try:
            loaded = json.loads(hs_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data["hosts"] = list(loaded.get("hosts") or [])
                data["routes"] = list(loaded.get("routes") or [])
                data["commits"] = list(loaded.get("commits") or [])
        except Exception:
            pass
    for h in clean_hosts:
        if h not in data["hosts"] and len(data["hosts"]) < 10:
            data["hosts"].append(h)
    for r in clean_routes:
        if r not in data["routes"] and len(data["routes"]) < 10:
            data["routes"].append(r)
    for c in clean_commits:
        if c not in data["commits"] and len(data["commits"]) < 6:
            data["commits"].append(c)
    hs_file.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")


def build_hot_surface_digest(date: str | None = None) -> str:
    """Build a compact daily signal-ranked digest of newly added scopes, interesting hosts, frontend routes, and commits."""
    day = date or today_str()
    hs_dir = FINDINGS_DIR / day / "_hot_surface"
    prog_entries: dict[str, dict[str, list[str]]] = {}

    if hs_dir.exists():
        for p in sorted(hs_dir.glob("*.json")):
            try:
                item = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                continue
            if not isinstance(item, dict):
                continue
            hosts = [str(h).strip() for h in (item.get("hosts") or []) if str(h).strip()]
            routes = [str(r).strip() for r in (item.get("routes") or []) if str(r).strip()]
            commits = [str(c).strip() for c in (item.get("commits") or []) if str(c).strip()]
            if hosts or routes or commits:
                prog_entries[p.stem] = {"hosts": hosts, "routes": routes, "commits": commits}

    new_scopes_file = TARGETS_DIR / "_new_scopes.json"
    if new_scopes_file.exists():
        try:
            ns_data = json.loads(new_scopes_file.read_text(encoding="utf-8"))
            for slug, entry in (ns_data.get("programs") or {}).items():
                if not isinstance(entry, dict) or entry.get("date") != day:
                    continue
                assets = [f"NEW-SCOPE: {str(a).strip()}" for a in (entry.get("assets") or [])[:5] if str(a).strip()]
                if not assets:
                    continue
                bucket = prog_entries.setdefault(slug, {"hosts": [], "routes": [], "commits": []})
                merged_hosts = list(dict.fromkeys(assets + bucket["hosts"]))
                bucket["hosts"] = merged_hosts
        except Exception:
            pass

    if not prog_entries:
        return ""

    _digest_host_kw = (
        "admin", "api", "graphql", "oauth", "sso", "staging", "dev", "internal", "ops", "portal", "dashboard"
    )

    def _signal_score(entry: dict[str, list[str]]) -> int:
        score = 0
        for h in entry["hosts"]:
            hl = h.lower()
            if h.startswith("NEW-SCOPE:"):
                score += 50
            elif any(kw in hl for kw in _digest_host_kw):
                score += 15
            else:
                score += 2
        for r in entry["routes"]:
            rl = r.lower()
            if ":" in r or "{" in r or any(kw in rl for kw in HIGH_SIGNAL_ROUTE_KW):
                score += 10
            else:
                score += 2
        score += len(entry.get("commits") or []) * 18
        return score

    ranked = sorted(
        prog_entries.items(),
        key=lambda kv: (-_signal_score(kv[1]), kv[0]),
    )

    rows: list[str] = []
    for prog, entry in ranked[:25]:
        hosts = entry["hosts"][:5]
        routes = entry["routes"][:5]
        commits = (entry.get("commits") or [])[:3]
        parts = []
        if hosts:
            parts.append("hosts: " + ", ".join(hosts))
        if routes:
            parts.append("routes: " + ", ".join(routes))
        if commits:
            parts.append("commits: " + ", ".join(commits))
        if parts:
            rows.append(f"- {prog} -> " + " | ".join(parts))
    if not rows:
        return ""
    header = [
        f"NOVA v5.4 LIVE HOT-SURFACE DIGEST ({day})",
        "=" * 44,
        "Scope baru, commit sensitif & aset/route JS prioritas hari ini (diurutkan berdasarkan sinyal tertinggi):",
        "",
    ]
    return "\n".join(header + rows)


def build_new_scope_flash(date: str | None = None, last_alert_ts: int = 0) -> tuple[str, int]:
    """Build an intraday alert message for brand-new scopes/assets detected after the morning digest."""
    day = date or today_str()
    new_scopes_file = TARGETS_DIR / "_new_scopes.json"
    if not new_scopes_file.exists():
        return "", last_alert_ts
    try:
        ns_data = json.loads(new_scopes_file.read_text(encoding="utf-8"))
    except Exception:
        return "", last_alert_ts

    matched: list[tuple[str, dict]] = []
    for slug, entry in (ns_data.get("programs") or {}).items():
        if not isinstance(entry, dict):
            continue
        if entry.get("date") != day:
            continue
        added_at = int(entry.get("added_at") or 0)
        if added_at > last_alert_ts:
            matched.append((slug, entry))
    if not matched:
        return "", last_alert_ts

    max_ts = max(int(e.get("added_at") or 0) for _, e in matched)
    matched.sort(key=lambda kv: (-int(kv[1].get("added_at") or 0), kv[0]))

    blocks: list[str] = []
    has_waf_blocked = False
    for slug, entry in matched[:10]:
        raw_assets = [str(a).strip() for a in (entry.get("assets") or []) if str(a).strip()][:10]
        if not raw_assets:
            continue
        hosts_snap = load_hosts_state(slug)
        asset_lines: list[str] = []
        for raw_a in raw_assets:
            h_clean = raw_a.lstrip("=")
            info = hosts_snap.get(h_clean) if isinstance(hosts_snap, dict) else None
            if isinstance(info, dict) and info.get("http_status"):
                st = info.get("http_status")
                if st == 403:
                    badge = "[403 WAF-BLOCKED di IP Cloud -> cek dari IP rumah/HP]"
                    has_waf_blocked = True
                elif st == 200:
                    badge = "[200 LIVE]"
                else:
                    badge = f"[{st}]"
            else:
                badge = "[baru masuk antrean]"
            asset_lines.append(f"  - {raw_a} {badge}")
        blocks.append(f"* {slug} ({len(entry.get('assets') or [])} aset baru):\n" + "\n".join(asset_lines))

    if not blocks:
        return "", max_ts

    lines = [
        f"NOVA v5.4 NEW-SCOPE FLASH ({day})",
        "=" * 40,
        "Scope/aset paid HackerOne baru terdeteksi di run terbaru & langsung diprioritaskan:",
        "",
        *blocks,
    ]
    if has_waf_blocked:
        lines.extend([
            "",
            "Catatan: Aset bertanda 403 WAF-BLOCKED memblokir IP cloud GitHub Actions sehingga aman untuk dicek manual lewat browser/IP rumah dengan kompetisi scanner minim.",
        ])
    return "\n".join(lines), max_ts


def collect_findings(date: str | None = None) -> list[dict]:
    """Collect and severity-sort validated Medium/High/Critical findings for a given UTC date."""
    day_dir = FINDINGS_DIR / (date or today_str())
    out = []
    if not day_dir.exists():
        return out
    for f in sorted(day_dir.rglob("*.json")):
        if "_hot_surface" in f.parts:
            continue
        try:
            obj = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            continue
        sev = str(obj.get("severity_hint") or "").lower()
        if sev not in ALLOWED_REPORT_SEVERITIES:
            continue
        out.append(obj)
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    out.sort(key=lambda x: sev_rank.get(x.get("severity_hint", "low"), 9))
    return out


def build_briefing(date: str | None = None, include_ai: bool = True) -> str:
    """Build daily Markdown briefing of AI-validated findings."""
    findings = collect_findings(date)
    lines = [
        f"NOVA v5.4 VALIDATED BRIEFING - {date or today_str()}",
        "=" * 48,
    ]
    if not findings:
        lines.append("Tidak ada temuan valid baru pada run ini. Mesin tetap memantau aset & JS.")
        return "\n".join(lines)

    if include_ai:
        ai_notes = summarize_findings(findings)
        if ai_notes:
            lines.append("## Ringkasan Laporan Tervalidasi AI (Siap Kirim)")
            lines.append(ai_notes)
            lines.append("")

    by_prog: dict[str, list[dict]] = {}
    for f in findings:
        by_prog.setdefault(f.get("program", "?"), []).append(f)

    lines.append(f"Programs: {len(by_prog)} | Validated Reports: {len(findings)}")
    lines.append("")
    for prog, fl in by_prog.items():
        lines.append(f"### {prog} ({len(fl)} laporan siap kirim)")
        for f in fl[:10]:
            score = f.get("ai_score", "-")
            rep_file = f.get("report_file", "-")
            lines.append(
                f"[{f.get('severity_hint', '?').upper()} | AI:{score}/100] {f.get('type')} | {f.get('url', '')}"
            )
            lines.append(f"    Judul : {f.get('report_title', '-')[:160]}")
            lines.append(f"    Bukti : {f.get('evidence', '')[:180]}")
            lines.append(f"    File  : {rep_file}")
        if len(fl) > 10:
            lines.append(f"    ... +{len(fl) - 10} laporan lagi di findings/")
        lines.append("")
    lines.append("File REPORT-*.md lengkap dengan bukti HTTP/DNS & langkah reproduksi dikirim sebagai dokumen lampiran.")
    return "\n".join(lines)


def tg_send_text(text: str, chat_id: str = "") -> bool:
    """Send briefing message in Telegram-safe chunks."""
    target_chat = chat_id or TG_GENERAL or TG_DATA
    if not (TG_TOKEN and target_chat):
        print("[!] Telegram belum diset (TELEGRAM_TOKEN / TELEGRAM_GENERAL_ID). Briefing hanya file.")
        return False
    ok = True
    for i in range(0, len(text), 3800):
        try:
            r = requests.post(
                f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage",
                json={"chat_id": target_chat, "text": text[i : i + 3800]},
                timeout=20,
            )
            if r.status_code != 200:
                print(f"[!] Telegram sendMessage HTTP {r.status_code}")
                ok = False
        except Exception as e:
            print(f"[!] Telegram gagal: {type(e).__name__}")
            ok = False
    return ok


def tg_send_report_documents(day_dir: Path) -> int:
    """Send each individual REPORT-*.md file directly to Telegram as a ready-to-submit document."""
    target_chat = TG_GENERAL or TG_DATA
    if not (TG_TOKEN and target_chat and day_dir.exists()):
        return 0
    sent = 0
    for rpt in sorted(day_dir.rglob("REPORT-*.md"))[:15]:
        title_line = rpt.stem
        try:
            first_line = rpt.read_text(encoding="utf-8", errors="ignore").splitlines()[0]
            if first_line.startswith("# "):
                title_line = first_line[2:].strip()[:120]
        except Exception:
            pass
        caption = f"🚨 [LAPORAN SIAP KIRIM] {rpt.parent.name}: {title_line}"
        try:
            with open(rpt, "rb") as fh:
                r = requests.post(
                    f"https://api.telegram.org/bot{TG_TOKEN}/sendDocument",
                    data={"chat_id": target_chat, "caption": caption[:1000]},
                    files={"document": fh},
                    timeout=35,
                )
                if r.status_code == 200:
                    sent += 1
                else:
                    print(f"[!] Gagal kirim dokumen report HTTP {r.status_code}")
        except Exception as e:
            print(f"[!] Error kirim dokumen report: {type(e).__name__}")
    return sent


VAULT_HEADER = b"NV1"
VAULT_FILENAME = "_findings_vault.enc"


def _get_vault_key() -> str:
    """Resolve encryption key from environment or gitignored .env.local."""
    for env_name in ("NVIDIA_API_KEY", "TELEGRAM_TOKEN"):
        val = os.environ.get(env_name, "").strip()
        if val:
            return val
    env_file = ROOT / ".env.local"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                if k.strip() in ("NVIDIA_API_KEY", "TELEGRAM_TOKEN") and v.strip():
                    return v.strip()
    return ""


def _xor_keystream(data: bytes, key: bytes, nonce: bytes) -> bytes:
    """XOR data against a SHA-256 counter-mode keystream derived from (key, nonce)."""
    out = bytearray(len(data))
    offset = 0
    counter = 0
    total = len(data)
    while offset < total:
        block = hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
        end = min(offset + 32, total)
        for i in range(end - offset):
            out[offset + i] = data[offset + i] ^ block[i]
        offset = end
        counter += 1
    return bytes(out)


def encrypt_findings_vault(secret: str | None = None) -> int:
    """Compress and authenticate-encrypt recent reports/briefings into state/_findings_vault.enc."""
    key_str = (secret if secret is not None else _get_vault_key()).strip()
    if not key_str or not FINDINGS_DIR.exists():
        return 0

    candidates = [
        p
        for p in FINDINGS_DIR.rglob("*")
        if p.is_file() and p.suffix in (".md", ".json") and "_hot_surface" not in p.parts
    ]
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    bundle: dict[str, str] = {}
    if (STATE_DIR / VAULT_FILENAME).exists():
        try:
            vault_raw = base64.b64decode((STATE_DIR / VAULT_FILENAME).read_text(encoding="ascii").strip())
            if len(vault_raw) >= 67 and vault_raw[:3] == VAULT_HEADER:
                s0, n0, t0, c0 = vault_raw[3:19], vault_raw[19:35], vault_raw[35:67], vault_raw[67:]
                dk0 = hashlib.pbkdf2_hmac("sha256", key_str.encode("utf-8"), s0, 50_000, dklen=64)
                if hmac.compare_digest(t0, hmac.new(dk0[32:], s0 + n0 + c0, hashlib.sha256).digest()):
                    existing = json.loads(zlib.decompress(_xor_keystream(c0, dk0[:32], n0)).decode("utf-8"))
                    if isinstance(existing, dict):
                        bundle.update(existing)
        except Exception:
            pass

    for p in candidates[:40]:
        rel = p.relative_to(FINDINGS_DIR).as_posix()
        try:
            bundle[rel] = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
    if not bundle:
        return 0

    if len(bundle) > 50:
        ordered_keys = sorted(
            bundle.keys(),
            key=lambda k: (0 if "/REPORT-" in k or k.startswith("REPORT-") else 1, k),
            reverse=False,
        )
        # Keep the newest reports first alongside latest supporting files up to 50 entries.
        report_keys = sorted([k for k in bundle if "REPORT-" in k], reverse=True)
        other_keys = sorted([k for k in bundle if "REPORT-" not in k], reverse=True)
        keep_keys = (report_keys + other_keys)[:50]
        bundle = {k: bundle[k] for k in keep_keys}

    compressed = zlib.compress(json.dumps(bundle, ensure_ascii=False).encode("utf-8"), level=6)
    salt = os.urandom(16)
    nonce = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", key_str.encode("utf-8"), salt, 50_000, dklen=64)
    enc_key, mac_key = dk[:32], dk[32:]
    ct = _xor_keystream(compressed, enc_key, nonce)
    tag = hmac.new(mac_key, salt + nonce + ct, hashlib.sha256).digest()
    payload = base64.b64encode(VAULT_HEADER + salt + nonce + tag + ct).decode("ascii")

    STATE_DIR.mkdir(exist_ok=True)
    (STATE_DIR / VAULT_FILENAME).write_text(payload + "\n", encoding="utf-8")
    return len(bundle)


def decrypt_findings_vault(secret: str | None = None, out_dir: Path | None = None) -> list[str]:
    """Authenticate and decrypt state/_findings_vault.enc back into findings/."""
    vault_path = STATE_DIR / VAULT_FILENAME
    if not vault_path.exists():
        return []
    key_str = (secret if secret is not None else _get_vault_key()).strip()
    if not key_str:
        raise ValueError("Missing vault secret key (set NVIDIA_API_KEY / GROQ_API_KEY or .env.local)")

    raw = base64.b64decode(vault_path.read_text(encoding="ascii").strip())
    if len(raw) < 3 + 16 + 16 + 32 or raw[:3] != VAULT_HEADER:
        raise ValueError("Malformed findings vault header")
    salt = raw[3:19]
    nonce = raw[19:35]
    tag = raw[35:67]
    ct = raw[67:]

    dk = hashlib.pbkdf2_hmac("sha256", key_str.encode("utf-8"), salt, 50_000, dklen=64)
    enc_key, mac_key = dk[:32], dk[32:]
    expected_tag = hmac.new(mac_key, salt + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Invalid vault key or tampered ciphertext")

    compressed = _xor_keystream(ct, enc_key, nonce)
    bundle = json.loads(zlib.decompress(compressed).decode("utf-8"))
    target_root = (out_dir or FINDINGS_DIR).resolve()
    target_root.mkdir(parents=True, exist_ok=True)
    restored: list[str] = []
    for rel, content in bundle.items():
        dest = (target_root / rel).resolve()
        if not str(dest).startswith(str(target_root)):
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        restored.append(rel)
    return sorted(restored)


def cmd_pull_findings(args) -> None:
    """Decrypt state/_findings_vault.enc into local findings/ directory."""
    restored = decrypt_findings_vault()
    if not restored:
        print("[=] Belum ada _findings_vault.enc di state/.")
        return
    print(f"[+] Vault decrypted: {len(restored)} file dipulihkan ke findings/:")
    for rel in restored:
        print(f"    - findings/{rel}")


def cmd_brief(args) -> None:
    """Generate daily briefing Markdown and dispatch briefing + REPORT-*.md files via Telegram."""
    findings = collect_findings(args.date)
    day = args.date or today_str()
    day_dir = FINDINGS_DIR / day

    tok_state = "SET" if TG_TOKEN else "MISSING"
    gen_state = "SET" if TG_GENERAL else "MISSING"
    dat_state = "SET" if TG_DATA else "MISSING"
    nv_state = "SET" if os.environ.get("NVIDIA_API_KEY", "").strip() else "MISSING"
    print(
        f"[*] Config status: TELEGRAM_TOKEN={tok_state} | GENERAL_ID={gen_state} | "
        f"DATA_ID={dat_state} | NVIDIA_API_KEY={nv_state}"
    )

    if not findings and args.send_telegram and not args.force:
        print("[=] 0 laporan valid baru pada run ini -> Telegram tidak dikirim (anti-spam).")

    text = build_briefing(args.date, include_ai=not getattr(args, "no_ai", False))
    FINDINGS_DIR.mkdir(exist_ok=True)
    out = FINDINGS_DIR / f"BRIEFING-{day}.md"
    out.write_text(text, encoding="utf-8")

    try:
        vault_cnt = encrypt_findings_vault()
        if vault_cnt:
            print(f"[+] Vault tersinkron: {vault_cnt} file terenkripsi ke state/{VAULT_FILENAME}")
    except Exception as e:
        print(f"[!] Vault sync skipped: {type(e).__name__}")

    msg_ok = False
    docs_sent = 0
    if args.send_telegram and (findings or args.force):
        msg_ok = tg_send_text(text)
        docs_sent = tg_send_report_documents(day_dir)

    archive_chat = TG_DATA or TG_GENERAL
    if args.send_telegram and TG_TOKEN and archive_chat and findings and day_dir.exists():
        import zipfile

        DATA_DIR.mkdir(exist_ok=True)
        zpath = DATA_DIR / f"NOVA_VALIDATED_REPORTS_{day}.zip"
        with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
            for p in day_dir.rglob("*"):
                if p.is_file() and "_hot_surface" not in p.parts:
                    z.write(p, p.relative_to(FINDINGS_DIR))
        try:
            with open(zpath, "rb") as fh:
                requests.post(
                    f"https://api.telegram.org/bot{TG_TOKEN}/sendDocument",
                    data={"chat_id": archive_chat, "caption": f"📦 NOVA Validated Reports & Evidence ({day})"},
                    files={"document": fh},
                    timeout=60,
                )
        except Exception as e:
            print(f"[!] Kirim zip gagal: {type(e).__name__}")

    digest_sent = False
    scope_flash_sent = False
    if args.send_telegram and TG_TOKEN and TG_DATA and TG_DATA != TG_GENERAL:
        STATE_DIR.mkdir(exist_ok=True)
        digest_marker = STATE_DIR / "_last_digest_date.txt"
        scope_ts_marker = STATE_DIR / "_last_new_scope_ts.txt"
        last_digest = digest_marker.read_text(encoding="utf-8", errors="ignore").strip() if digest_marker.exists() else ""
        if last_digest != day:
            digest_text = build_hot_surface_digest(day)
            if digest_text and tg_send_text(digest_text, chat_id=TG_DATA):
                digest_marker.write_text(day, encoding="utf-8")
                digest_sent = True
                _, morning_ts = build_new_scope_flash(day, 0)
                if morning_ts > 0:
                    scope_ts_marker.write_text(str(morning_ts), encoding="utf-8")
        else:
            try:
                last_scope_ts = int(scope_ts_marker.read_text(encoding="utf-8", errors="ignore").strip() or "0") if scope_ts_marker.exists() else 0
            except ValueError:
                last_scope_ts = 0
            flash_text, flash_ts = build_new_scope_flash(day, last_scope_ts)
            if flash_text and tg_send_text(flash_text, chat_id=TG_DATA):
                scope_ts_marker.write_text(str(flash_ts), encoding="utf-8")
                scope_flash_sent = True

    print(
        f"[+] Briefing: {out.name} | validated_reports: {len(findings)} | "
        f"tg_msg_sent: {msg_ok} | tg_docs_sent: {docs_sent} | digest_sent: {digest_sent} | scope_flash_sent: {scope_flash_sent}"
    )

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        try:
            with open(step_summary, "a", encoding="utf-8") as sf:
                sf.write(
                    f"\n### Status Validasi & Telegram\n"
                    f"- Secrets: `TELEGRAM_TOKEN={tok_state}`, `GENERAL_ID={gen_state}`, `DATA_ID={dat_state}`, `NVIDIA_API_KEY={nv_state}`\n"
                    f"- Laporan Valid (Lolos AI Gate): **{len(findings)}**\n"
                    f"- Terkirim ke Telegram: pesan=`{msg_ok}`, dokumen laporan=`{docs_sent}`\n"
                )
        except Exception:
            pass


# ------------------------------------------------------------------- scope

def cmd_scope(args) -> None:
    """Audit & normalize targets/*.txt preserving explicit subdomains and `!` excludes."""
    STATE_DIR.mkdir(exist_ok=True)
    print("=== NOVA SCOPE AUDIT (v2.2) ===")
    for f in sorted(TARGETS_DIR.glob("*.txt")):
        if f.stem == "test_target" or f.stem.startswith("_"):
            continue
        status, inc_count, exc_count, invalid = audit_target_file(f)
        print(f"  [{status}] {f.name}: {inc_count} include, {exc_count} exclude")
        if invalid:
            print(f"      invalid dilepas/diabaikan: {invalid}")
    print("[=] Scope audit selesai.")


# -------------------------------------------------------------------- run

def load_priority_programs(targets_dir: Path, ttl_seconds: int = 48 * 3600) -> list[str]:
    """Load Priority-0 programs from _private_focus.txt and active 48h entries in _new_scopes.json."""
    ordered: list[str] = []
    seen: set[str] = set()

    priv_file = targets_dir / "_private_focus.txt"
    if priv_file.exists():
        for line in priv_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            ln = line.strip()
            if ln and not ln.startswith("#") and ln not in seen:
                ordered.append(ln)
                seen.add(ln)

    ns_file = targets_dir / "_new_scopes.json"
    if ns_file.exists():
        now = time.time()
        try:
            data = json.loads(ns_file.read_text(encoding="utf-8"))
            fresh_items: list[tuple[float, str]] = []
            for slug, entry in (data.get("programs") or {}).items():
                if not isinstance(entry, dict):
                    continue
                added_at = float(entry.get("added_at") or 0)
                if (now - added_at) <= ttl_seconds:
                    fresh_items.append((added_at, slug))
            fresh_items.sort(key=lambda kv: (-kv[0], kv[1]))
            for _, slug in fresh_items:
                if slug not in seen:
                    ordered.append(slug)
                    seen.add(slug)
        except Exception:
            pass

    return ordered


def pick_batch_programs(
    count: int = 16,
    run_number: int = 1,
    targets_dir: Path | None = None,
    state_dir: Path | None = None,
) -> list[str]:
    """Select a hybrid batch placing priority-0 new/private scopes ahead of round-robin and backlog."""
    tdir = targets_dir or TARGETS_DIR
    sdir = state_dir or STATE_DIR
    focus = load_focus_programs(tdir)
    all_progs = focus if focus else sorted(
        p.stem for p in tdir.glob("*.txt") if p.stem != "test_target" and not p.stem.startswith("_")
    )
    if not all_progs:
        return []

    n = len(all_progs)
    all_set = set(all_progs)
    priority_progs = [p for p in load_priority_programs(tdir) if p in all_set]
    has_existing_state = any(sdir.glob("*.subs.txt")) or any(sdir.glob("*.hosts.json"))
    fresh_progs: list[str] = []
    if has_existing_state:
        fresh_progs = [
            p
            for p in all_progs
            if not (sdir / f"{p}.subs.txt").exists()
            and not (sdir / f"{p}.hosts.json").exists()
            and not (sdir / f"{p}.queue.txt").exists()
        ]
    front_progs = list(dict.fromkeys([*priority_progs, *fresh_progs]))

    if n <= count:
        ordered = list(front_progs)
        seen_full = set(ordered)
        rot_off = (run_number * max(1, n // 4)) % n
        for step in range(n):
            p = all_progs[(rot_off + step) % n]
            if p not in seen_full:
                ordered.append(p)
                seen_full.add(p)
        return ordered

    backlog_slots = max(2, count * 3 // 8)
    fresh_slots = min(len(front_progs), max(4, count // 3)) if front_progs else 0
    rr_slots = max(1, count - backlog_slots - fresh_slots)

    selected: list[str] = []
    seen: set[str] = set()
    for p in front_progs[:fresh_slots]:
        if p not in seen:
            selected.append(p)
            seen.add(p)

    offset = (run_number * rr_slots) % n
    added_rr = 0
    for step in range(n):
        if added_rr >= rr_slots:
            break
        p = all_progs[(offset + step) % n]
        if p not in seen:
            selected.append(p)
            seen.add(p)
            added_rr += 1

    queued_scores: list[tuple[int, str]] = []
    for p in all_progs:
        if p in seen:
            continue
        qfile = sdir / f"{p}.queue.txt"
        if qfile.exists():
            qlen = sum(1 for ln in qfile.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip())
            if qlen > 0:
                queued_scores.append((qlen, p))
    queued_scores.sort(key=lambda kv: (-kv[0], kv[1]))

    if queued_scores:
        pool_sz = min(len(queued_scores), backlog_slots * 2)
        top_pool = [p for _, p in queued_scores[:pool_sz]]
        q_off = run_number % pool_sz
        for i in range(min(backlog_slots, pool_sz)):
            cand = top_pool[(q_off + i) % pool_sz]
            if cand not in seen:
                selected.append(cand)
                seen.add(cand)

    idx = (offset + rr_slots) % n
    while len(selected) < count and len(selected) < n:
        cand = all_progs[idx]
        if cand not in seen:
            selected.append(cand)
            seen.add(cand)
        idx = (idx + 1) % n

    return selected


def cmd_pick_batch(args) -> None:
    """Print comma-separated hybrid program batch for workflow rotation."""
    batch = pick_batch_programs(count=args.count, run_number=args.run_number)
    print(",".join(batch))


def pick_sharded_batches(
    shards: int = 6,
    per_shard: int = 35,
    run_number: int = 1,
    targets_dir: Path | None = None,
    state_dir: Path | None = None,
    explicit_programs: list[str] | None = None,
) -> list[list[str]]:
    """Split target programs round-robin across parallel CI shards with zero overlap."""
    shards = max(1, shards)
    if explicit_programs:
        pool = [p.strip() for p in explicit_programs if p.strip()]
    else:
        pool = pick_batch_programs(
            count=shards * max(1, per_shard),
            run_number=run_number,
            targets_dir=targets_dir,
            state_dir=state_dir,
        )
    buckets: list[list[str]] = [[] for _ in range(shards)]
    for idx, prog in enumerate(pool):
        buckets[idx % shards].append(prog)
    return buckets


def cmd_pick_shards(args) -> None:
    """Emit balanced shard lists as JSON and optional GitHub Actions output variables."""
    explicit = [p.strip() for p in args.programs.split(",") if p.strip()] if args.programs else None
    buckets = pick_sharded_batches(
        shards=args.shards,
        per_shard=args.per_shard,
        run_number=args.run_number,
        explicit_programs=explicit,
    )
    if args.github_output:
        with open(args.github_output, "a", encoding="utf-8") as fh:
            for idx, bucket in enumerate(buckets):
                fh.write(f"shard_{idx}={','.join(bucket)}\n")
    print(json.dumps(buckets))


def cmd_run(args) -> None:
    """Run full monitor -> probe -> verify -> diff -> brief pipeline."""
    if args.programs:
        programs = [p.strip() for p in args.programs.split(",") if p.strip()]
    elif not getattr(args, "all", False):
        focus = load_focus_programs(TARGETS_DIR)
        programs = focus if focus else list_programs()
    else:
        programs = list_programs()

    print(f"=== NOVA v2.2 RUN {now_utc()} ===")
    print(f"Programs ({len(programs)}): {', '.join(programs)}")
    for prog in programs:
        print(f"\n---- {prog} ----")
        cmd_monitor(argparse.Namespace(program=prog, merge_file=args.merge_file))
        if args.skip_probe:
            continue
        cmd_probe(argparse.Namespace(program=prog, batch_file=None))
        cmd_verify(argparse.Namespace(program=prog, probe_file=None, new_file=None, rebuild=False))
        cmd_diff(argparse.Namespace(program=prog, budget=getattr(args, "diff_budget", None)))
    print(f"\n=== SELESAI {now_utc()} ===")
    cmd_brief(
        argparse.Namespace(
            date=None,
            send_telegram=args.send_telegram,
            force=False,
            no_ai=getattr(args, "no_ai", False),
        )
    )


# -------------------------------------------------------------------- CLI

def cmd_whitebox(args) -> None:
    """Run defensive static commit code review across paid HackerOne SOURCE_CODE repositories."""
    from whitebox_audit import run_whitebox_audit

    run_whitebox_audit(
        targets_dir=TARGETS_DIR,
        state_dir=STATE_DIR,
        persist_fn=_persist_findings,
        max_repos=args.max_repos,
        max_commits_per_repo=args.max_commits,
        max_ai_reviews=args.max_ai_reviews,
        budget_seconds=args.budget,
        record_commit_fn=lambda prog, items: _record_hot_surface(prog, new_commits=items),
    )


def sync_scopes_if_needed(
    targets_dir: Path,
    state_dir: Path,
    limit: int = 210,
    include_intigriti: bool = False,
    stale_hours: float = 0.0,
) -> list[str]:
    """Refresh paid wildcard targets when uncached or older than stale_hours."""
    marker = state_dir / "_last_scope_sync.txt"
    source_manifest = targets_dir / "_source_repos.json"
    focus_file = targets_dir / "_focus.txt"
    focus_fresh_ver = False
    if focus_file.exists():
        first_line = (focus_file.read_text(encoding="utf-8", errors="ignore").splitlines() or [""])[0]
        focus_fresh_ver = "NOVA v5.4" in first_line
    if stale_hours > 0 and marker.exists() and source_manifest.exists() and focus_fresh_ver:
        try:
            last_ts = float(marker.read_text(encoding="utf-8", errors="ignore").strip() or "0")
            if (time.time() - last_ts) < stale_hours * 3600:
                print("[=] Scope sync masih segar, lewati.")
                return load_focus_programs(targets_dir)
        except ValueError:
            pass

    from scope_sync import sync_paid_scopes

    old_focus = set(load_focus_programs(targets_dir))
    focus_now = [
        p
        for p in load_focus_programs(targets_dir)[:14]
        if (targets_dir / f"{p}.txt").exists()
        and "hackerone"
        in ((targets_dir / f"{p}.txt").read_text(encoding="utf-8", errors="ignore").splitlines() or [""])[0].lower()
    ]
    synced = sync_paid_scopes(
        targets_dir,
        limit=limit,
        include_intigriti=include_intigriti,
        preserve_focus=focus_now,
        platforms=("hackerone",),
    )
    if synced:
        state_dir.mkdir(parents=True, exist_ok=True)
        marker.write_text(str(int(time.time())), encoding="utf-8")
        added = [p for p in synced if p not in old_focus]
        preview = ", ".join(added[:8]) + (" ..." if len(added) > 8 else "")
        print(
            f"[+] Scope sync: {len(synced)} aktif | {len(added)} program baru"
            + (f" ({preview})" if added else "")
        )
    return synced


def main() -> None:
    ap = argparse.ArgumentParser(
        description="NOVA v2.2 - Intelligent Recon, AI Validation Gate & Report Generator"
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scope", help="normalisasi & audit targets/*.txt (aman utk subdomain & !exclude)")
    s.set_defaults(func=cmd_scope)

    def _cmd_sync(a) -> None:
        synced = sync_scopes_if_needed(
            TARGETS_DIR,
            STATE_DIR,
            limit=a.limit,
            include_intigriti=a.include_intigriti,
            stale_hours=a.if_stale_hours,
        )
        print(f"[=] Synced {len(synced)} paid wildcard scopes.")

    s = sub.add_parser("sync-scopes", help="tarik otomatis scope wildcard berbayar resmi ke targets/")
    s.add_argument("--limit", type=int, default=350)
    s.add_argument("--include-intigriti", action="store_true")
    s.add_argument("--if-stale-hours", type=float, default=0.0)
    s.set_defaults(func=_cmd_sync)

    s = sub.add_parser("monitor", help="discovery pasif + diff state + antrean probe")
    s.add_argument("--program", required=True)
    s.add_argument("--merge-file", default=None, help="file subfinder tambahan utk digabung")
    s.set_defaults(func=cmd_monitor)

    s = sub.add_parser("probe", help="probe host (follow same-host redirect) & update snapshot hosts")
    s.add_argument("--program", required=True)
    s.add_argument("--batch-file", default=None)
    s.set_defaults(func=cmd_probe)

    s = sub.add_parser("verify", help="verifikasi + AI Validation Gate + generate REPORT-*.md")
    s.add_argument("--program", required=True)
    s.add_argument("--probe-file", default=None)
    s.add_argument("--new-file", default=None)
    s.add_argument("--rebuild", action="store_true")
    s.set_defaults(func=cmd_verify)

    s = sub.add_parser("diff", help="pantau perubahan host & diff JS bundle + AI Validation Gate")
    s.add_argument("--program", required=True)
    s.add_argument("--budget", type=int, default=None)
    s.set_defaults(func=cmd_diff)

    s = sub.add_parser("brief", help="kirim briefing + dokumen REPORT-*.md siap kirim ke Telegram")
    s.add_argument("--date", default=None)
    s.add_argument("--send-telegram", action="store_true")
    s.add_argument("--force", action="store_true")
    s.add_argument("--no-ai", action="store_true")
    s.set_defaults(func=cmd_brief)

    s = sub.add_parser("pull-findings", help="dekripsi state/_findings_vault.enc ke folder findings/")
    s.set_defaults(func=cmd_pull_findings)

    s = sub.add_parser("whitebox", help="audit statis commit terbaru repo open-source HackerOne berbayar")
    s.add_argument("--max-repos", type=int, default=60)
    s.add_argument("--max-commits", type=int, default=3)
    s.add_argument("--max-ai-reviews", type=int, default=30)
    s.add_argument("--budget", type=int, default=300)
    s.set_defaults(func=cmd_whitebox)

    s = sub.add_parser("pick-batch", help="pilih batch program hybrid round-robin + antrean backlog")
    s.add_argument("--count", type=int, default=16)
    s.add_argument("--run-number", type=int, default=1)
    s.set_defaults(func=cmd_pick_batch)

    s = sub.add_parser("pick-shards", help="bagi batch program ke N shard paralel untuk matrix CI")
    s.add_argument("--shards", type=int, default=6)
    s.add_argument("--per-shard", type=int, default=35)
    s.add_argument("--run-number", type=int, default=1)
    s.add_argument("--programs", default="")
    s.add_argument("--github-output", default="")
    s.set_defaults(func=cmd_pick_shards)

    s = sub.add_parser("run", help="pipeline lengkap utk target pilihan / semua")
    s.add_argument("--programs", default=None, help="koma-separated; default _focus.txt atau semua")
    s.add_argument("--all", action="store_true", help="abaikan targets/_focus.txt")
    s.add_argument("--merge-file", default=None)
    s.add_argument("--skip-probe", action="store_true")
    s.add_argument("--diff-budget", type=int, default=None)
    s.add_argument("--send-telegram", action="store_true")
    s.add_argument("--no-ai", action="store_true")
    s.set_defaults(func=cmd_run)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
    if _HAD_EXECUTOR_TIMEOUT:
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        except Exception:
            pass
        os._exit(0)
