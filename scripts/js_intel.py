"""JavaScript bundle change diffing, route extraction, cloud asset discovery, and secret filtering."""

from __future__ import annotations

from datetime import datetime, timezone
import base64
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urljoin, urlparse


VENDOR_JS_RE = re.compile(
    r"(jquery|bootstrap|gtag|googletagmanager|google-analytics|analytics\.js|"
    r"recaptcha|hcaptcha|turnstile|cloudflare|polyfill|lodash|moment\.min|"
    r"axios\.min|swiper|chart\.min|jsrsasign|validator\.min|react-dom|"
    r"vue\.runtime|sentry|datadog|intercom|zendesk|onetrust|cookiebot|"
    r"hotjar|clarity\.ms|facebook\.net|fbevents|tiktok\.com|snapchat)",
    re.IGNORECASE,
)

# Normalize content-hashed filenames such as main.a1b2c3d4.js or esbuild chunk-262V7VMP.js.
HASH_CHUNK_RE = re.compile(
    r"([.\-_])(?:[a-fA-F0-9]{6,32}|[A-Z0-9]{8,12})(?=(?:\.hashedasset|\.chunk|\.bundle|\.min)?\.m?js$)"
)

ENDPOINT_RE = re.compile(
    r"""['"`]((?:/api/|/v[1-9][0-9]?/|/graphql(?:/[a-z0-9_\-]+)?|/internal/|/admin/|/management/|/private/|/auth/|/oauth2?/|/webhook[s]?/|/billing/|/export|/users/|/debug/|/actuator/|/frontend/|/backend/|/rest/|/webapi/|/gateway/|/trpc/|/rpc/)[a-zA-Z0-9_\-./:{}]{1,90})['"`]"""
)

TEMPLATE_ENDPOINT_RE = re.compile(
    r"`(?:\$\{[^}`\r\n]{1,80}\})?((?:/(?:api|v[1-9][0-9]?|graphql|internal|admin|management|private|auth|oauth2?|webhooks?|billing|export|users|debug|actuator|frontend|backend|rest|webapi|gateway|trpc|rpc)(?:/|$))[a-zA-Z0-9_\-./:{}$()]{1,120})(?:\?[^`\r\n]*)?`"
)
_TPL_SUFFIX_EXPR_RE = re.compile(r"([a-zA-Z0-9_\-])\$\{[^}`\r\n]+\}")
_TPL_SEGMENT_EXPR_RE = re.compile(r"\$\{[^}`\r\n]+\}")

IGNORE_ROUTE_PARTS = (
    "/api/v1/widget",
    "/api/v2/widget",
    "/api/v1/analytics",
    "/api/v1/events",
    "/api/v1/track",
    "/api/v1/metrics",
    "/api/v1/telemetry",
    "/api/v1/ping",
    "/api/v1/health",
    "/api/v1/status",
    "/api/v1/locales",
    "/api/v1/translations",
    ".png",
    ".jpg",
    ".jpeg",
    ".svg",
    ".css",
    ".woff",
    ".ico",
)

HIGH_SIGNAL_ROUTE_KW = (
    "/admin",
    "/internal",
    "/private",
    "/graphql",
    "/auth",
    "/oauth",
    "/billing",
    "/export",
    "/webhook",
    "/users",
    "/management",
    "/debug",
    "/actuator",
    "/secret",
    "/token",
    "/tenant",
    "/frontend",
    "/backend",
    "/rest",
    "/webapi",
    "/gateway",
    "/trpc",
)

GRAPHQL_OP_RE = re.compile(
    r"\b(?:query|mutation|subscription)\s+([A-Z][A-Za-z0-9_]{2,50})\b"
)

SENSITIVE_KEY_RE = re.compile(
    r"\b(impersonate|isAdmin|isSuperAdmin|adminRole|internalToken|"
    r"bypassAuth|debugMode|featureFlags?|redirect_?uri|callback_?url)\b",
    re.IGNORECASE,
)

SOURCEMAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"<>]+)")

S3_URL_RE = re.compile(
    r"https?://(?:([a-z0-9][a-z0-9.\-_]{2,61})\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com|"
    r"s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com/([a-z0-9][a-z0-9.\-_]{2,61}))",
    re.IGNORECASE,
)

FIREBASE_URL_RE = re.compile(
    r"https://([a-z0-9][a-z0-9\-]{2,60}(?:\.[a-z0-9\-]+)?\.(?:firebaseio\.com|firebasedatabase\.app))",
    re.IGNORECASE,
)

GCS_URL_RE = re.compile(
    r"https?://(?:storage\.googleapis\.com/([a-z0-9][a-z0-9.\-_]{2,61})(?=[/?'\"\s])|"
    r"([a-z0-9][a-z0-9.\-_]{2,61})\.storage\.googleapis\.com)",
    re.IGNORECASE,
)

AZURE_BLOB_RE = re.compile(
    r"https://([a-z0-9]{3,24}\.blob\.core\.windows\.net/[a-z0-9][a-z0-9\-]{2,62})",
    re.IGNORECASE,
)

DO_SPACES_RE = re.compile(
    r"https?://([a-z0-9][a-z0-9.\-]{2,61}\.(?:nyc3|sfo2|sfo3|ams3|sgp1|lon1|fra1|tor1|blr1|syd1)\.digitaloceanspaces\.com)",
    re.IGNORECASE,
)

FIREBASE_STORAGE_BUCKET_RE = re.compile(
    r"""(?:storageBucket['"]?\s*[:=]\s*['"]|firebasestorage\.googleapis\.com/v0/b/)([a-z0-9][a-z0-9.\-]{2,61}\.(?:appspot\.com|firebasestorage\.app))""",
    re.IGNORECASE,
)

SUPABASE_URL_RE = re.compile(
    r"https://([a-z0-9]{12,32})\.supabase\.co",
    re.IGNORECASE,
)

SECRET_PATTERNS = (
    ("AWS Access Key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    (
        "GitHub token",
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{30,60}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("GitLab token", re.compile(r"\b(glpat-[A-Za-z0-9\-_]{20,50})\b")),
    ("Stripe live key", re.compile(r"\b([sr]k_live_[A-Za-z0-9]{20,})\b")),
    ("Slack token", re.compile(r"\b(xox[baprs]-[0-9]{10,13}-[A-Za-z0-9\-]{10,})\b")),
    (
        "Slack webhook",
        re.compile(
            r"(https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+)"
        ),
    ),
    ("SendGrid key", re.compile(r"\b(SG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,})\b")),
    ("Resend API key", re.compile(r"\b(re_[A-Za-z0-9_]{28,50})\b")),
    ("Brevo API key", re.compile(r"\b(xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16})\b")),
    ("Mailgun key", re.compile(r"\b(key-[a-f0-9]{32})\b")),
    ("OpenAI project key", re.compile(r"\b(sk-proj-[A-Za-z0-9_\-]{40,180})\b")),
    ("Anthropic API key", re.compile(r"\b(sk-ant-api03-[A-Za-z0-9_\-]{50,140})\b")),
    ("OpenRouter API key", re.compile(r"\b(sk-or-v1-[a-f0-9]{64})\b")),
    ("Perplexity API key", re.compile(r"\b(pplx-[A-Za-z0-9]{48})\b")),
    ("xAI API key", re.compile(r"\b(xai-[A-Za-z0-9]{60,120})\b")),
    ("LangSmith API key", re.compile(r"\b(lsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10})\b")),
    ("Groq API key", re.compile(r"\b(gsk_[A-Za-z0-9]{40,80})\b")),
    ("HuggingFace token", re.compile(r"\b(hf_[A-Za-z0-9]{34,60})\b")),
    ("Supabase PAT", re.compile(r"\b(sbp_[a-f0-9]{40})\b")),
    ("Grafana Service Account token", re.compile(r"\b(glsa_[A-Za-z0-9]{32}_[a-f0-9]{8})\b")),
    ("PyPI API token", re.compile(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,180})\b")),
    ("Shopify private token", re.compile(r"\b(shp(?:at|ca|ss|pa)_[a-fA-F0-9]{32})\b")),
    ("Telegram Bot token", re.compile(r"\b([0-9]{8,10}:AA[A-Za-z0-9_\-]{33})\b")),
    ("NPM access token", re.compile(r"\b(npm_[A-Za-z0-9]{36})\b")),
    ("Doppler service token", re.compile(r"\b(dp\.(?:pt|st|ct)\.[A-Za-z0-9_]{36,60})\b")),
    ("Linear API key", re.compile(r"\b(lin_api_[A-Za-z0-9]{40})\b")),
    ("HashiCorp Vault token", re.compile(r"\b(hvs\.[A-Za-z0-9_\-]{24,90})\b")),
    ("Databricks PAT", re.compile(r"\b(dapi[a-f0-9]{32})\b")),
    ("PlanetScale token", re.compile(r"\b(pscale_tkn_[A-Za-z0-9_\-]{32,80})\b")),
    ("Vercel access token", re.compile(r"\b(vcp_[A-Za-z0-9]{24,70})\b")),
    ("DigitalOcean PAT", re.compile(r"\b(dop_v1_[a-f0-9]{64})\b")),
    ("Postman API key", re.compile(r"\b(PMAK-[a-f0-9]{24}-[a-f0-9]{34})\b")),
    ("HubSpot private app token", re.compile(r"\b(pat-(?:na1|eu1)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b")),
    ("Notion integration token", re.compile(r"\b(ntn_[A-Za-z0-9]{40,60})\b")),
    ("Figma access token", re.compile(r"\b(figd_[A-Za-z0-9_\-]{35,60})\b")),
    ("Airtable PAT", re.compile(r"\b(pat[A-Za-z0-9]{14}\.[a-f0-9]{64})\b")),
    ("Atlassian API token", re.compile(r"\b(ATATT3xFfGF0[A-Za-z0-9_\-=]{40,220})\b")),
    ("Mapbox secret token", re.compile(r"\b(sk\.eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{10,})\b")),
    (
        "Database credentials URI",
        re.compile(
            r"((?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|rediss?|amqp)://"
            r"[^/\s'\":<>]{2,64}:[^@\s'\"<>]{8,128}@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,24})"
        ),
    ),
    (
        "Google Service Account",
        re.compile(r'"type"\s*:\s*"service_account"[\s\S]{1,250}?"private_key"\s*:'),
    ),
    (
        "Private key block",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[A-Za-z0-9+/=\r\n\\n]{220,}-----END [A-Z ]*?PRIVATE KEY-----"
        ),
    ),
    (
        "Hardcoded Bearer JWT",
        re.compile(
            r"Bearer\s+(eyJ[A-Za-z0-9_\-]{20,}\.eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,})"
        ),
    ),
    (
        "Hardcoded Basic Auth header",
        re.compile(
            r"""['"]Authorization['"]\s*:\s*['"]Basic\s+([A-Za-z0-9+/]{24,}={0,2})['"]"""
        ),
    ),
)

FP_CONTEXT_HINTS = (
    "example",
    "sample",
    "dummy",
    "placeholder",
    "your_key",
    "your-api-key",
    "test_key",
    "jsrsasign",
    "node-forge",
    "pkcs8",
    "mock",
    "redact",
    "localhost",
    "127.0.0.1",
    "user:pass",
    "username:password",
)

MAX_ROUTES_PER_BUNDLE = 250
MAX_OPS_PER_BUNDLE = 100
MAX_BUNDLES_PER_PROGRAM = 300


def redact(value: str, keep: int = 4) -> str:
    """Redact the middle of a sensitive token for safe reporting."""
    v = value.strip()
    if len(v) <= keep * 2 + 3:
        return v[:keep] + "***"
    return v[:keep] + "..." + v[-keep:]


def canonical_js_key(js_url: str) -> str:
    """Normalize a versioned JS URL so deploy hashes map to the same logical bundle."""
    parsed = urlparse(js_url.strip())
    path = HASH_CHUNK_RE.sub(r"\1HASH", parsed.path)
    return f"{parsed.scheme}://{parsed.netloc.lower()}{path}"


def is_vendor_js(js_url: str, body_head: str = "") -> bool:
    """Return True for third-party/vendor JS libraries unlikely to contain target routes."""
    if VENDOR_JS_RE.search(js_url):
        return True
    head = body_head[:400].lower()
    return any(
        marker in head
        for marker in ("jquery foundation", "jsrsasign", "/*! bootstrap", "react-dom")
    )


JS_LINE_COMMENT_RE = re.compile(r"(?m)^\s*//.*$")
JS_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]{0,4000}?\*/")


def extract_cloud_urls(js_text: str) -> dict[str, list[str]]:
    """Extract unique AWS S3, Firebase Realtime DB, GCS, and Azure Blob URLs outside JS comments."""
    active_code = JS_BLOCK_COMMENT_RE.sub(" ", JS_LINE_COMMENT_RE.sub(" ", js_text))
    s3_buckets = set()
    for m in S3_URL_RE.finditer(active_code):
        bucket = (m.group(1) or m.group(2) or "").lower().strip(".")
        if bucket and not any(
            ig in bucket for ig in ("example", "test-bucket", "your-bucket", "amazonaws", "esp-link")
        ):
            s3_buckets.add(f"https://{bucket}.s3.amazonaws.com")

    firebase_dbs = set()
    for m in FIREBASE_URL_RE.finditer(active_code):
        host = m.group(1).lower()
        if not any(ig in host for ig in ("example", "your-project", "dummy")):
            firebase_dbs.add(f"https://{host}")

    gcs_buckets = set()
    for m in GCS_URL_RE.finditer(active_code):
        bucket = (m.group(1) or m.group(2) or "").lower().strip(".")
        if bucket and not any(ig in bucket for ig in ("example", "your-bucket", "googleapis", "gstatic")):
            gcs_buckets.add(f"https://storage.googleapis.com/{bucket}")

    azure_blobs = set()
    for m in AZURE_BLOB_RE.finditer(active_code):
        blob_path = m.group(1).lower().strip("/")
        if blob_path and not any(ig in blob_path for ig in ("example", "contoso", "youraccount")):
            azure_blobs.add(f"https://{blob_path}?restype=container&comp=list")

    do_spaces = set()
    for m in DO_SPACES_RE.finditer(active_code):
        sp_host = m.group(1).lower().strip(".")
        if sp_host and not any(ig in sp_host for ig in ("example", "dummy", "your-space")):
            do_spaces.add(f"https://{sp_host}")

    fb_storage = set()
    for m in FIREBASE_STORAGE_BUCKET_RE.finditer(active_code):
        bucket = m.group(1).lower().strip(".")
        if bucket and not any(ig in bucket for ig in ("example", "your-project", "dummy", "demo-project")):
            fb_storage.add(f"https://firebasestorage.googleapis.com/v0/b/{bucket}/o?maxResults=25")

    return {
        "s3_urls": sorted(s3_buckets)[:25],
        "firebase_urls": sorted(firebase_dbs)[:15],
        "gcs_urls": sorted(gcs_buckets)[:15],
        "azure_urls": sorted(azure_blobs)[:15],
        "do_spaces_urls": sorted(do_spaces)[:10],
        "firebase_storage_urls": sorted(fb_storage)[:10],
    }


def extract_supabase_configs(js_text: str) -> list[tuple[str, str]]:
    """Extract unique (https://<ref>.supabase.co, anon_jwt) pairs from active JS/HTML state."""
    active_code = JS_BLOCK_COMMENT_RE.sub(" ", JS_LINE_COMMENT_RE.sub(" ", js_text))
    refs = {m.group(1).lower() for m in SUPABASE_URL_RE.finditer(active_code)}
    if not refs:
        return []

    anon_by_ref: dict[str, str] = {}
    fallback_anon: str = ""
    for m in _RAW_JWT_RE.finditer(active_code):
        tok = m.group(0)
        parts = tok.split(".")
        if len(parts) < 3:
            continue
        seg = parts[1]
        try:
            padded = seg + ("=" * (-len(seg) % 4))
            claims = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8", "ignore"))
        except Exception:
            continue
        if not isinstance(claims, dict):
            continue
        if str(claims.get("role") or "").strip() != "anon":
            continue
        iss = str(claims.get("iss") or "").lower()
        ref = str(claims.get("ref") or "").strip().lower()
        if ref and ref in refs:
            anon_by_ref[ref] = tok
        elif "supabase" in iss and not fallback_anon:
            fallback_anon = tok

    out: list[tuple[str, str]] = []
    for ref in sorted(refs)[:4]:
        tok = anon_by_ref.get(ref) or (fallback_anon if len(refs) == 1 else "")
        if tok:
            out.append((f"https://{ref}.supabase.co", tok))
    return out


def extract_js_intel(js_text: str, js_url: str) -> dict:
    """Extract API routes, GraphQL operations, sensitive keywords, and sourcemap URL."""
    routes = set()
    for match in ENDPOINT_RE.findall(js_text):
        route = match.strip()
        lower = route.lower()
        if len(route) < 4 or any(part in lower for part in IGNORE_ROUTE_PARTS):
            continue
        routes.add(route)
    for tpl_match in TEMPLATE_ENDPOINT_RE.findall(js_text):
        cleaned = _TPL_SUFFIX_EXPR_RE.sub(r"\1", tpl_match.strip())
        cleaned = _TPL_SEGMENT_EXPR_RE.sub("{param}", cleaned).rstrip("/")
        if not cleaned.startswith("/"):
            continue
        lower = cleaned.lower()
        if len(cleaned) < 4 or any(part in lower for part in IGNORE_ROUTE_PARTS):
            continue
        routes.add(cleaned[:110])

    gql_ops = set(GRAPHQL_OP_RE.findall(js_text))
    keywords = {m.lower() for m in SENSITIVE_KEY_RE.findall(js_text)}

    sourcemap_url = None
    sm = SOURCEMAP_RE.search(js_text[-2500:] if len(js_text) > 2500 else js_text)
    if sm:
        raw_map = sm.group(1).strip()
        if raw_map and not raw_map.startswith("data:"):
            sourcemap_url = urljoin(js_url, raw_map)

    return {
        "sha256": hashlib.sha256(js_text.encode("utf-8", "ignore")).hexdigest()[:20],
        "routes": sorted(routes)[:MAX_ROUTES_PER_BUNDLE],
        "graphql_ops": sorted(gql_ops)[:MAX_OPS_PER_BUNDLE],
        "keywords": sorted(keywords)[:30],
        "sourcemap_url": sourcemap_url,
    }


PUBLIC_CLIENT_KEY_PREFIXES = ("phc_", "pk_live_", "pk_test_", "gtm-", "ua-")
PUBLIC_CLIENT_SDK_MARKERS = (
    "posthog",
    "raygun",
    "rg4js",
    "dreamdata",
    "amplitude",
    "mixpanel",
    "segment",
    "bugsnag",
    "datadog",
    "intercom",
    "hotjar",
    "clarity",
    "launchdarkly",
    "pendo",
    "fullstory",
    "logrocket",
    "rudderstack",
    "braze",
    "heap",
    "recaptcha",
    "hcaptcha",
    "turnstile",
    "algolia",
)
BACKEND_SECRET_PREFIXES = ("phx_", "phs_", "sk_live_", "rk_live_", "private_key", "service_account")
_X_PUBLIC_BEARER_RE = re.compile(r"A{10,}[A-Za-z0-9%+/=_\-]{16,}")
_X_WEB_CLIENT_HINTS = (
    "twimg.com",
    "x.com",
    "twitter.com",
    "/1.1/guest/activate",
    "guest_token",
    "xcms:",
)


def is_public_client_key(name: str, value: str, context: str = "") -> bool:
    """Return True if a key/token is an intentional public frontend analytics/telemetry key."""
    val_l = (value or "").strip().lower()
    combined = f"{name or ''} {value or ''} {context or ''}".lower()
    if any(b in combined for b in BACKEND_SECRET_PREFIXES):
        return False
    if val_l and any(val_l.startswith(pfx) for pfx in PUBLIC_CLIENT_KEY_PREFIXES):
        return True
    if any(pfx in combined for pfx in ("phc_", "pk_live_", "pk_test_")):
        return True
    if (_X_PUBLIC_BEARER_RE.search(value or "") or "bearer aaaaa" in combined) and any(
        hint in combined for hint in _X_WEB_CLIENT_HINTS
    ):
        return True
    return any(marker in combined for marker in PUBLIC_CLIENT_SDK_MARKERS)


def _has_real_entropy(token: str) -> bool:
    """Reject low-entropy or repeated dummy strings."""
    core = re.sub(
        r"^(AKIA|gh[pousr]_|github_pat_|glpat-|[sr]k_live_|xox[baprs]-|SG\.|re_|xkeysib-|"
        r"key-|sk-proj-|sk-ant-api03-|sk-or-v1-|pplx-|xai-|lsv2_(?:pt|sk)_|gsk_|hf_|sbp_|glsa_|pypi-|"
        r"shp(?:at|ca|ss|pa)_|npm_|dp\.[a-z]{2}\.|lin_api_|"
        r"hvs\.|dapi|pscale_tkn_|vcp_|dop_v1_|PMAK-|pat-(?:na1|eu1)-|ntn_|figd_|pat|ATATT3xFfGF0|sk\.|eyJ)",
        "",
        token,
    )
    if len(set(core)) < 7:
        return False
    if any(seq in core.lower() for seq in ("12345678", "abcdefgh", "00000000", "xxxxxxxx", "${")):
        return False
    return True


_RAW_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{16,}")


def _find_supabase_service_role_jwt(js_text: str) -> tuple[str, int, int] | None:
    """Detect Supabase JWTs whose decoded claims hold role=service_role while ignoring anon JWTs."""
    for m in _RAW_JWT_RE.finditer(js_text):
        tok = m.group(0)
        parts = tok.split(".")
        if len(parts) < 3:
            continue
        seg = parts[1]
        try:
            padded = seg + ("=" * (-len(seg) % 4))
            claims = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8", "ignore"))
        except Exception:
            continue
        if not isinstance(claims, dict):
            continue
        role = str(claims.get("role") or "").strip()
        iss = str(claims.get("iss") or "").lower()
        if role == "service_role" and ("supabase" in iss or bool(claims.get("ref"))):
            return tok, m.start(), m.end()
    return None


def scan_js_secrets(js_text: str, js_url: str, verify_live: bool = False) -> list[dict]:
    """Scan JS or HTML text for high-confidence leaked secrets while suppressing known FPs."""
    if is_vendor_js(js_url, js_text):
        return []

    parsed = urlparse(js_url)
    findings = []
    matched_items: list[tuple[str, str, int, int]] = []
    for name, rx in SECRET_PATTERNS:
        m = rx.search(js_text)
        if m:
            token = m.group(1) if m.groups() else m.group(0)
            matched_items.append((name, token, m.start(), m.end()))
            if len(matched_items) >= 4:
                break

    supa = _find_supabase_service_role_jwt(js_text)
    if supa:
        matched_items.insert(0, ("Supabase service_role JWT", supa[0], supa[1], supa[2]))

    for name, token, m_start, m_end in matched_items:
        start = max(0, m_start - 120)
        end = min(len(js_text), m_end + 120)
        raw_ctx = js_text[start:end]
        wide_ctx = js_text[max(0, m_start - 300) : min(len(js_text), m_end + 1200)] + " " + js_url
        ctx = raw_ctx.lower()
        if any(hint in ctx for hint in FP_CONTEXT_HINTS):
            continue
        if is_public_client_key(name, token, wide_ctx):
            continue
        if name not in ("Google Service Account", "Supabase service_role JWT") and not _has_real_entropy(token):
            continue

        confidence = "strong"
        ev_suffix = ""
        resp_suffix = ""
        if verify_live:
            try:
                from secret_verify import verify_credential_status

                cred_status, cred_proof = verify_credential_status(name, token)
            except Exception:
                cred_status, cred_proof = "unverified", ""
            if cred_status == "revoked":
                continue
            if cred_status == "active":
                confidence = "verified-live"
                ev_suffix = f" [VERIFIED ACTIVE: {cred_proof}]"
                resp_suffix = f"\n\n[Read-only identity verification]: {cred_proof}"

        redacted_token = redact(token, 5)
        safe_snippet = raw_ctx.replace(token, redacted_token).replace("\n", " ").strip()[:300]
        findings.append(
            {
                "type": "js-secret",
                "url": js_url,
                "host": parsed.netloc.lower(),
                "severity_hint": "critical",
                "confidence": confidence,
                "evidence": f"{name}: {redacted_token}{ev_suffix}"[:260],
                "request_evidence": f"GET {parsed.path or '/'} HTTP/1.1\nHost: {parsed.netloc}",
                "response_evidence": (
                    f"HTTP/1.1 200 OK\nContent-Type: application/javascript\n\n"
                    f"... {safe_snippet} ...{resp_suffix}"
                ),
                "next": "Verifikasi validitas token secara pasif (jangan eksekusi write/destruct), cek scope program sebelum report.",
            }
        )
        break
    return findings


def load_js_state(state_dir: Path, program: str) -> dict:
    """Load persisted JS bundle snapshots for a program."""
    path = state_dir / f"{program}.js.json"
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_js_state(state_dir: Path, program: str, state: dict) -> None:
    """Persist bounded JS bundle snapshots without transient underscore fields."""
    state_dir.mkdir(exist_ok=True)
    cleaned = {
        k: {ek: ev for ek, ev in v.items() if not ek.startswith("_")}
        for k, v in state.items()
        if isinstance(v, dict)
    }
    if len(cleaned) > MAX_BUNDLES_PER_PROGRAM:
        ordered = sorted(
            cleaned.items(),
            key=lambda kv: kv[1].get("updated", ""),
            reverse=True,
        )[:MAX_BUNDLES_PER_PROGRAM]
        cleaned = dict(ordered)
    path = state_dir / f"{program}.js.json"
    path.write_text(json.dumps(cleaned, ensure_ascii=False, indent=1), encoding="utf-8")


def diff_js_bundle(
    js_url: str,
    js_text: str,
    js_state: dict,
    is_interesting_host: bool = False,
) -> tuple[dict | None, dict | None]:
    """Compare a JS bundle against its previous snapshot and attach newly seen routes/maps."""
    if is_vendor_js(js_url, js_text):
        return None, None

    key = canonical_js_key(js_url)
    intel = extract_js_intel(js_text, js_url)
    prev = js_state.get(key)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # Skip duplicate bundles whose sha256 was already analyzed on a sibling subdomain.
    seen_hashes = {
        v.get("sha256")
        for v in js_state.values()
        if isinstance(v, dict) and v.get("sha256")
    }
    if intel["sha256"] in seen_hashes:
        if prev:
            prev["last_url"] = js_url
            prev["updated"] = now
            return prev, None
        return {
            "last_url": js_url,
            "sha256": intel["sha256"],
            "routes": intel["routes"][:MAX_ROUTES_PER_BUNDLE],
            "graphql_ops": intel["graphql_ops"][:MAX_OPS_PER_BUNDLE],
            "updated": now,
        }, None

    if prev and prev.get("sha256") == intel["sha256"]:
        prev["last_url"] = js_url
        prev["updated"] = now
        return prev, None

    prev_routes = set(prev.get("routes", [])) if prev else set()
    prev_ops = set(prev.get("graphql_ops", [])) if prev else set()

    added_routes = sorted(set(intel["routes"]) - prev_routes)
    added_ops = sorted(set(intel["graphql_ops"]) - prev_ops)
    is_update = prev is not None

    high_signal_routes = [
        r for r in added_routes if any(kw in r.lower() for kw in HIGH_SIGNAL_ROUTE_KW)
    ]

    # Attach transient fields so nova.py always tests new routes and sourcemaps even on non-keyword hosts.
    entry = {
        "last_url": js_url,
        "sha256": intel["sha256"],
        "routes": sorted(prev_routes | set(intel["routes"]))[:MAX_ROUTES_PER_BUNDLE],
        "graphql_ops": sorted(prev_ops | set(intel["graphql_ops"]))[:MAX_OPS_PER_BUNDLE],
        "updated": now,
        "_unseen_hash": True,
        "_added_routes": (added_routes if is_update else (high_signal_routes or added_routes[:10])),
        "_sourcemap_url": intel["sourcemap_url"],
    }

    should_report = (
        (is_update and (len(added_routes) > 0 or len(added_ops) > 0))
        or (not is_update and is_interesting_host and (len(high_signal_routes) > 0 or len(added_ops) > 0))
    )

    if not should_report:
        return entry, None

    routes_preview = (added_routes if is_update else high_signal_routes)[:12]
    ops_preview = added_ops[:10]
    parts = []
    if routes_preview:
        parts.append("routes baru: " + ", ".join(routes_preview))
    if ops_preview:
        parts.append("GraphQL ops baru: " + ", ".join(ops_preview))
    if intel["keywords"]:
        parts.append("flags: " + ", ".join(intel["keywords"][:6]))

    parsed = urlparse(js_url)
    prev_sha = prev.get("sha256", "none") if prev else "none"
    finding = {
        "type": "js-diff",
        "url": js_url,
        "host": parsed.netloc.lower(),
        "canonical_key": key,
        "is_update": is_update,
        "severity_hint": "medium" if is_update else "low",
        "confidence": "strong" if is_update else "medium",
        "added_routes": added_routes[:30],
        "added_ops": added_ops[:20],
        "sourcemap_url": intel["sourcemap_url"],
        "evidence": (
            ("Deploy JS berubah -> " if is_update else "JS host prioritas -> ")
            + " | ".join(parts)
        ),
        "request_evidence": f"GET {parsed.path or '/'} HTTP/1.1\nHost: {parsed.netloc}",
        "response_evidence": (
            f"Bundle Key: {key}\nPrevious SHA256: {prev_sha}\nNew SHA256: {intel['sha256']}\n"
            f"Added Routes ({len(added_routes)}): {', '.join(routes_preview)}\n"
            f"Added GraphQL Ops ({len(added_ops)}): {', '.join(ops_preview)}"
        ),
        "next": "Review manual di browser/proxy: uji kontrol akses (IDOR/authz) pada endpoint atau operasi baru sesuai scope.",
    }
    return entry, finding


_PARAM_VAR_RE = re.compile(r"(?:\$\{[^}]+\}|\{[^}]+\}|:[a-zA-Z0-9_]+)")
_LEADING_BASE_VAR_RE = re.compile(r"^(?:\$\{[^}]+\}|\{[a-zA-Z0-9_.]+\})(?=/)")
_OPTIONAL_SEG_RE = re.compile(r"\{/:[a-zA-Z0-9_]+\}")
_FULL_URL_RE = re.compile(r"""https?://([a-z0-9.\-_]{3,120})(/[a-zA-Z0-9_\-./:?=&]{4,100})?""", re.IGNORECASE)
_SNIPPET_MARKERS = (
    "fetch(",
    "axios.",
    ".get(",
    "Authorization",
    "Bearer ",
    "apiKey",
    "client_secret",
    "internal",
    "admin",
    "graphql",
    "swagger",
    "openapi",
    "process.env",
    "NEXT_PUBLIC_",
    "window.__",
)


def normalize_parameterized_routes(routes: list[str]) -> list[str]:
    """Convert parameterized and optional-segment JS paths/URLs into concrete GET candidates."""
    out: list[str] = []
    seen: set[str] = set()

    def _add(cand: str) -> None:
        if cand and cand not in seen and " " not in cand and "'" not in cand and '"' not in cand:
            seen.add(cand)
            out.append(cand)

    for raw in routes:
        r = _LEADING_BASE_VAR_RE.sub("", str(raw or "").strip())
        if not r or not (r.startswith("/") or r.startswith(("http://", "https://"))):
            continue
        variants = (
            [_OPTIONAL_SEG_RE.sub("", r), _OPTIONAL_SEG_RE.sub("/1", r)]
            if _OPTIONAL_SEG_RE.search(r)
            else [r]
        )
        for v in variants:
            if not v:
                continue
            if _PARAM_VAR_RE.search(v):
                for sample in ("1", "me"):
                    _add(_PARAM_VAR_RE.sub(sample, v))
            else:
                _add(v)
    return out


def extract_in_scope_hosts_and_urls(js_text: str, scope_roots: list[str]) -> tuple[list[str], list[str]]:
    """Extract deterministic in-scope subdomains and full API URLs from active JS code."""
    active_code = JS_BLOCK_COMMENT_RE.sub(" ", JS_LINE_COMMENT_RE.sub(" ", js_text))
    roots = [r.lower().lstrip("*.").strip(".") for r in (scope_roots or []) if r]
    subs: set[str] = set()
    api_urls: set[str] = set()
    if not roots:
        return [], []
    for m in _FULL_URL_RE.finditer(active_code):
        host = m.group(1).lower().strip(".")
        path = m.group(2) or ""
        if not any(host == root or host.endswith("." + root) for root in roots):
            continue
        subs.add(host)
        lower_p = path.lower()
        if path and any(kw in lower_p for kw in ("/api/", "/v1/", "/v2/", "/v3/", "/internal/", "/admin/", "/graphql", "/export", "/users", "/swagger", "/openapi")):
            if not any(part in lower_p for part in IGNORE_ROUTE_PARTS):
                api_urls.add(f"https://{host}{path}")
    return sorted(subs)[:40], sorted(api_urls)[:25]


def extract_high_signal_snippets(js_text: str, max_chars: int = 3500) -> str:
    """Extract deduplicated +-140 char windows around high-signal markers in active JS code."""
    active_code = JS_BLOCK_COMMENT_RE.sub(" ", JS_LINE_COMMENT_RE.sub(" ", js_text))
    if not active_code:
        return ""
    windows: list[str] = []
    seen_ranges: list[tuple[int, int]] = []
    lower = active_code.lower()
    for marker in _SNIPPET_MARKERS:
        m_low = marker.lower()
        idx = 0
        hits = 0
        while hits < 3:
            pos = lower.find(m_low, idx)
            if pos == -1:
                break
            idx = pos + len(marker)
            start = max(0, pos - 140)
            end = min(len(active_code), pos + len(marker) + 140)
            if any(not (end <= s or start >= e) for s, e in seen_ranges):
                continue
            seen_ranges.append((start, end))
            snippet = active_code[start:end].replace("\n", " ").strip()
            if snippet:
                windows.append(snippet)
            hits += 1
    combined = "\n---\n".join(windows)
    return combined[:max_chars]


_INLINE_NEXT_RE = re.compile(
    r"""<script[^>]+id=["']__NEXT_DATA__["'][^>]*>([\s\S]{10,40000}?)</script>""",
    re.IGNORECASE,
)
_INLINE_WINDOW_RE = re.compile(
    r"""window\.__(?:INITIAL_STATE|NUXT|ENV|CONFIG|APP_CONFIG)__\s*=\s*(\{[\s\S]{10,20000}?\})(?:;|\s*</script>)""",
    re.IGNORECASE,
)


def extract_inline_state(html: str) -> str:
    """Extract SSR JSON payloads (__NEXT_DATA__, window.__INITIAL_STATE__, etc.) from HTML."""
    if not html:
        return ""
    chunks: list[str] = []
    for rx in (_INLINE_NEXT_RE, _INLINE_WINDOW_RE):
        for m in rx.finditer(html):
            val = m.group(1).strip()
            if val:
                chunks.append(val)
    return "\n".join(chunks)[:25_000]


_NEXT_BUILD_ID_RE = re.compile(r'"buildId"\s*:\s*"([a-zA-Z0-9_\-]{6,64})"')
_JS_CHUNK_PATH_RE = re.compile(
    r"""['"]((?:/?(?:_next/)?(?:static|assets)/[^'"\s<>?#]{3,140}\.m?js))['"]""",
    re.IGNORECASE,
)
_ESBUILD_CHUNK_RE = re.compile(
    r"""['"](\./[a-zA-Z0-9_\-/]{1,90}\.m?js|/?chunk[.\-_][A-Za-z0-9_\-]{6,32}\.m?js)['"]"""
)
_MANIFEST_ROUTE_RE = re.compile(
    r"""['"](/(?:admin|internal|billing|auth|account|user|users|api|graphql|config|vendor|partner|settings|dashboard)[a-zA-Z0-9_\-/:]{0,80})['"]""",
    re.IGNORECASE,
)
_WEBPACK_CHUNK_MAP_RE = re.compile(
    r"""(?:\b([a-zA-Z0-9_\-]{1,32})|"([a-zA-Z0-9_\-]{1,40})")\s*:\s*"([a-f0-9]{6,20})" """[:-1],
    re.IGNORECASE,
)
_CHUNK_PRIORITY_WORDS = (
    "admin", "internal", "billing", "auth", "account", "user",
    "api", "graphql", "config", "vendor", "partner", "settings", "dashboard",
)


def extract_manifest_and_chunk_urls(text: str, base_url: str) -> tuple[list[str], list[str]]:
    """Extract Next.js build manifests, Webpack lazy chunks, and high-signal page routes."""
    if not text or not base_url:
        return [], []

    parsed_base = urlparse(base_url)
    origin = f"{parsed_base.scheme}://{parsed_base.netloc}" if parsed_base.scheme and parsed_base.netloc else base_url
    chunk_urls: list[str] = []
    seen_chunks: set[str] = set()
    routes: list[str] = []
    seen_routes: set[str] = set()

    def _add_chunk(raw_path: str) -> None:
        if not raw_path or is_vendor_js(raw_path):
            return
        if raw_path.startswith(("http://", "https://")):
            norm = raw_path
        elif raw_path.startswith("./"):
            norm = urljoin(base_url, raw_path)
        else:
            norm = urljoin(origin.rstrip("/") + "/", raw_path.lstrip("/"))
        if norm not in seen_chunks:
            seen_chunks.add(norm)
            chunk_urls.append(norm)

    m_bid = _NEXT_BUILD_ID_RE.search(text)
    if m_bid:
        bid = m_bid.group(1)
        _add_chunk(f"/_next/static/{bid}/_buildManifest.js")
        _add_chunk(f"/_next/static/{bid}/_ssgManifest.js")

    for m in _JS_CHUNK_PATH_RE.finditer(text):
        p = m.group(1)
        if p.startswith(("static/", "assets/")):
            p = ("/_next/" + p) if "_next" in text else ("/" + p)
        _add_chunk(p)

    for em in _ESBUILD_CHUNK_RE.finditer(text):
        _add_chunk(em.group(1))
        if len(chunk_urls) >= 60:
            break

    # Detect webpack chunk hash maps like {12:"a1b2c3d4", admin:"deadbeef"} paired with static/chunks/
    if "static/chunks" in text or "__webpack_require__" in text:
        prefix = "/_next/static/chunks/" if "/_next/" in text or "static/chunks" in text else "/static/chunks/"
        for wm in _WEBPACK_CHUNK_MAP_RE.finditer(text):
            cid = wm.group(1) or wm.group(2)
            chash = wm.group(3)
            if cid and chash and len(chash) >= 8:
                _add_chunk(f"{prefix}{cid}.{chash}.js")
                if len(chunk_urls) >= 30:
                    break

    for rm in _MANIFEST_ROUTE_RE.finditer(text):
        rp = rm.group(1)
        if not any(part in rp.lower() for part in IGNORE_ROUTE_PARTS) and rp not in seen_routes:
            seen_routes.add(rp)
            routes.append(rp)

    chunk_urls.sort(
        key=lambda u: (
            0 if "_buildmanifest" in u.lower() else (1 if any(k in u.lower() for k in _CHUNK_PRIORITY_WORDS) else 2),
            len(u),
        )
    )
    routes.sort(key=lambda r: (0 if any(k in r.lower() for k in _CHUNK_PRIORITY_WORDS[:6]) else 1, len(r)))
    return chunk_urls[:20], routes[:20]


_SM_VENDOR_PATH_PARTS = ("node_modules/", "webpack/", "vite/", ".pnpm/", "polyfills", "commonjs")


def extract_first_party_sourcemap_code(sm_body: str, max_chars: int = 1_200_000) -> str:
    """Decompile a JS sourcemap's first-party sourcesContent while stripping third-party vendor code."""
    if not sm_body:
        return ""
    try:
        data = json.loads(sm_body)
    except Exception:
        return sm_body[:max_chars]
    if not isinstance(data, dict):
        return sm_body[:max_chars]

    sources = data.get("sources") or []
    contents = data.get("sourcesContent") or []
    if not isinstance(contents, list) or not contents:
        return sm_body[:max_chars]

    parts: list[str] = []
    total_len = 0
    for idx, code in enumerate(contents):
        if not isinstance(code, str) or not code.strip():
            continue
        src_name = str(sources[idx]) if idx < len(sources) else f"chunk_{idx}.js"
        src_l = src_name.lower()
        if any(vp in src_l for vp in _SM_VENDOR_PATH_PARTS):
            continue
        piece = f"// SOURCE: {src_name}\n{code}\n"
        if total_len + len(piece) > max_chars:
            rem = max_chars - total_len
            if rem > 128:
                parts.append(piece[:rem])
            break
        parts.append(piece)
        total_len += len(piece)

    return "".join(parts) if parts else sm_body[:max_chars]


_NPM_UNSCOPED_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{5,70}$")
_NPM_SM_NODE_MOD_RE = re.compile(r"node_modules/([a-z0-9][a-z0-9._-]{5,70})/", re.IGNORECASE)
_NPM_LOCAL_SPEC_PREFIXES = ("file:", "workspace:", "link:", "git", "http://", "https://", "github:", "portal:", "patch:", "npm:")
_NPM_GENERIC_IGNORE = {
    "client", "server", "common", "shared", "utils", "config", "types", "components",
    "helpers", "vendor", "bundle", "styles", "assets", "icons", "theme", "hooks",
    "store", "router", "models", "services", "frontend", "backend", "mobile",
    "website", "webapp", "portal", "dashboard", "admin", "internal", "module",
    "plugin", "widget", "runtime", "polyfill", "polyfills", "webpack", "rollup",
    "esbuild", "babel", "eslint", "prettier", "typescript", "javascript", "crypto",
    "buffer", "stream", "events", "string", "object", "number", "assert", "timers",
}


def extract_npm_package_candidates(
    package_json_text: str = "",
    sourcemap_body: str = "",
    brand_tokens: set[str] | None = None,
) -> list[str]:
    """Extract high-signal unscoped internal npm package names from exposed package.json or sourcemaps."""
    tokens = {t.lower() for t in (brand_tokens or set()) if len(t) >= 3}
    candidates: list[str] = []
    seen: set[str] = set()

    def _consider(raw_name: str, require_brand: bool = False) -> None:
        name = str(raw_name or "").strip().lower()
        if not name or name.startswith("@") or name in seen or name in _NPM_GENERIC_IGNORE:
            return
        if not _NPM_UNSCOPED_RE.fullmatch(name) or ".." in name:
            return
        has_brand = bool(tokens and any(tok in name for tok in tokens))
        if require_brand and not has_brand:
            return
        if not has_brand and "-" not in name:
            return
        seen.add(name)
        candidates.append(name)

    if package_json_text:
        try:
            pkg = json.loads(package_json_text)
        except Exception:
            pkg = None
        if isinstance(pkg, dict) and (isinstance(pkg.get("dependencies"), dict) or isinstance(pkg.get("devDependencies"), dict)):
            for section in ("dependencies", "devDependencies"):
                deps = pkg.get(section)
                if not isinstance(deps, dict):
                    continue
                for dep_name, ver_spec in deps.items():
                    ver_l = str(ver_spec or "").strip().lower()
                    if not ver_l or ver_l.startswith(_NPM_LOCAL_SPEC_PREFIXES):
                        continue
                    _consider(dep_name, require_brand=False)

    if sourcemap_body and tokens:
        try:
            sm = json.loads(sourcemap_body)
            sources = sm.get("sources") if isinstance(sm, dict) else None
        except Exception:
            sources = None
        if isinstance(sources, list):
            for src in sources:
                if not isinstance(src, str) or "node_modules/" not in src:
                    continue
                for m in _NPM_SM_NODE_MOD_RE.finditer(src):
                    _consider(m.group(1), require_brand=True)

    candidates.sort(key=lambda n: (0 if (tokens and any(tok in n for tok in tokens)) else 1, -len(n), n))
    return candidates[:5]
