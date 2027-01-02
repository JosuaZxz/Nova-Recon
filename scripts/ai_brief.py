"""AI validation gate and ready-to-submit bug report generator for NOVA v2.2."""

from __future__ import annotations

import base64
import json
import os
import re
from urllib.parse import urlparse
import requests

from h1_intel import fetch_h1_triage_context
from js_intel import is_public_client_key


NVIDIA_API_URL = "https://integrate.api.nvidia.com/v1/chat/completions"
VALIDATOR_NVIDIA_MODELS = (
    "nvidia/nemotron-3.5-super-vl-120b-a12b",
    "nvidia/nemotron-3.5-lightning-30b-a3b",
)
HUNTER_NVIDIA_MODELS = (
    "nvidia/nemotron-3.5-lightning-30b-a3b",
    "nvidia/nemotron-3.5-super-vl-120b-a12b",
)

WAF_OR_LOGIN_NOISE = (
    "attention required! | cloudflare",
    "request was blocked by our security service",
    "pardon our interruption",
    "access denied",
    "just a moment...",
    "cf-mitigated",
    "vercel security checkpoint",
    "firewall triggered",
    "ddos-guard",
    "incapsula incident id",
    "sucuri website firewall",
)

DIRECT_IMPACT_TYPES = (
    "exposure",
    "service-exposure",
    "takeover",
    "js-secret",
    "cors",
    "unauth-api",
    "cloud-takeover",
    "cloud-exposure",
    "supply-chain-script",
    "dependency-confusion",
    "code-audit",
    "code-secret",
)
ALLOWED_REPORT_SEVERITIES = {"medium", "high", "critical"}


_JWT_TOKEN_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}(?:\.[A-Za-z0-9_\-]*)?")
_JWT_PUBLIC_MARKER_RE = re.compile(
    r"(?:^|[._:\-\s/])(public|guest|anonymous|anon|storefront|unauthenticated)(?:$|[._:\-\s/])",
    re.IGNORECASE,
)
_JWT_PRIV_MARKER_RE = re.compile(
    r"(?:^|[._:\-\s/])(admin|staff|internal|super|superuser|superadmin|write|manage|owner|root|billing)(?:$|[._:\-\s/])",
    re.IGNORECASE,
)


_JWT_IDENTITY_OR_AUTH_KEYS = (
    "sub",
    "user_id",
    "userid",
    "uid",
    "email",
    "username",
    "account_id",
    "role",
    "roles",
    "scope",
    "scopes",
    "permissions",
    "admin",
    "is_admin",
    "groups",
)
_BLOCKCHAIN_LEDGER_MARKERS = (
    "evm_address",
    "ethereum_nonce",
    "staked_node_id",
    "staked_account_id",
    "auto_renew_period",
    "receiver_sig_required",
    '"_type":"ed25519"',
    '"_type":"ecdsa',
    '"jsonrpc":"2.0"',
    "block_number",
    "block_hash",
    "parent_hash",
    "gas_used",
    "gas_price",
    "lamports",
    "merkle_root",
    "validator_pubkey",
    "max_automatic_token_associations",
)
_OFFCHAIN_PII_OR_SECRET_MARKERS = (
    '"email":',
    '"phone":',
    '"phone_number":',
    '"ssn":',
    '"iban":',
    '"credit_card":',
    '"password":',
    '"private_key":',
    '"mnemonic":',
    '"seed_phrase":',
    '"client_secret":',
    '"api_secret":',
    '"session_id":',
)


def is_public_blockchain_or_ticker_json(text: str, url: str = "") -> bool:
    """Return True when payload/URL represents public on-chain blockchain ledger or mirror-node output without off-chain PII."""
    if not text:
        return False
    compact = re.sub(r"\s+", "", text).lower()
    if any(m in compact for m in _OFFCHAIN_PII_OR_SECRET_MARKERS):
        return False
    url_l = (url or "").lower()
    if "account.publickey=" in url_l or "/eth/v1/" in url_l or '"jsonrpc":"2.0"' in compact:
        return True
    hits = sum(1 for m in _BLOCKCHAIN_LEDGER_MARKERS if m in compact)
    return hits >= 2


def is_public_guest_jwt(text: str) -> bool:
    """Return True if text embeds an anonymous/public JWT or an identity-less telemetry JWT."""
    if not text:
        return False
    found_public = False
    for m in _JWT_TOKEN_RE.finditer(text):
        parts = m.group(0).split(".")
        if len(parts) < 2:
            continue
        seg = parts[1]
        try:
            padded = seg + ("=" * (-len(seg) % 4))
            claims = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8", "ignore"))
        except Exception:
            continue
        if not isinstance(claims, dict):
            continue
        claim_vals: list[str] = []
        for ck in ("scope", "scopes", "client_id", "amr", "role", "roles", "aud", "permissions"):
            cv = claims.get(ck)
            if isinstance(cv, list):
                claim_vals.extend(str(x).lower() for x in cv)
            elif cv is not None:
                claim_vals.append(str(cv).lower())
        joined = " ".join(claim_vals)
        if joined and _JWT_PRIV_MARKER_RE.search(joined):
            return False
        if joined and _JWT_PUBLIC_MARKER_RE.search(joined):
            found_public = True
            continue
        present_keys = {str(k).lower() for k, v in claims.items() if v not in (None, "", [], {})}
        if not any(k in present_keys for k in _JWT_IDENTITY_OR_AUTH_KEYS):
            found_public = True
    return found_public


def deterministic_fp_check(finding: dict) -> tuple[bool, str]:
    """Fast deterministic pre-filter before calling the LLM validator."""
    ftype = finding.get("type", "")
    if ftype == "dangling-cname":
        return True, "Non-claimable CDN/ELB dangling CNAME (informative only)"

    # Bare js-diff (route strings in JS without proven unauthenticated 200 OK leak) is recon intel, NOT a reportable bug
    if ftype == "js-diff":
        return True, "JS route list alone is recon intel, not a reportable vulnerability without proven unauth data leak"

    if ftype == "host-change":
        return True, "Host status transition alone is recon intel, not a standalone vulnerability without proven exposure"

    if ftype == "sourcemap":
        return True, "Bare sourcemap without proven secret or unauthenticated API leak is Informative"

    if ftype == "graphql":
        return True, "GraphQL introspection alone without proven unauthenticated sensitive data leak is Informative (P5)"

    res_ev = (finding.get("response_evidence") or "").lower()
    ev_txt = (finding.get("evidence") or "").lower()
    url_l = (finding.get("url") or "").lower()
    if ftype == "cors":
        if finding.get("severity_hint") != "high":
            return True, "CORS reflection without Access-Control-Allow-Credentials: true"
        compact_cors = re.sub(r"\s+", "", res_ev)
        if '"documentation_url":' in compact_cors and not any(m in compact_cors for m in _OFFCHAIN_PII_OR_SECRET_MARKERS):
            return True, "CORS reflection on public documentation pointer stub without sensitive user data"

    if any(marker in res_ev or marker in ev_txt for marker in WAF_OR_LOGIN_NOISE):
        return True, "WAF block or challenge page detected in response evidence"

    if ftype in ("js-secret", "code-secret"):
        if is_public_client_key(
            finding.get("evidence", ""),
            "",
            f"{finding.get('response_evidence', '')} {finding.get('url', '')}",
        ) or any(
            m in res_ev or m in ev_txt
            for m in (
                "phc_",
                "rg4js(",
                "raygunapikey",
                "dreamdatawritekey",
                "amplitudeapikey",
                "amplitudeexperimentkey",
                "pk_live_",
                "pk_test_",
            )
        ):
            return True, "Public client-side analytics/telemetry key"
        if (
            "bearer aaaaa" in res_ev or "aaaaa..." in ev_txt or "twitter bearer" in ev_txt
        ) and any(
            h in f"{url_l} {res_ev}"
            for h in ("twimg.com", "x.com", "twitter.com", "guest/activate", "xcms")
        ):
            return True, "Public X/Twitter web-client Bearer token (used for anonymous /1.1/guest/activate.json)"

    if ftype == "unauth-api":
        if any(p in url_l for p in ("/authmethods", "/auth-methods", "/auth/providers", "/login-config", "/actions/users/session-info", "/pixel-auth", "/analytics-auth", "/telemetry-auth")):
            return True, "Pre-login authentication/CSRF/telemetry provider discovery endpoint (intentional anonymous UI/pixel config)"
        url_path = (urlparse(finding.get("url") or "").path or "").rstrip("/").lower()
        health_suffixes = (
            "/sys/health",
            "/sys/seal-status",
            "/health",
            "/healthz",
            "/readyz",
            "/livez",
            "/healthcheck",
            "/health-check",
        )
        if url_path.endswith(health_suffixes):
            return True, "Standard unauthenticated health-check/status endpoint (intentional service metadata)"
        compact_res = re.sub(r"\s+", "", res_ev)
        raw_res_ev = finding.get("response_evidence") or ""
        well_known_prefixes = (
            "/.well-known/openid-configuration",
            "/.well-known/oauth-authorization-server",
            "/.well-known/jwks.json",
            "/.well-known/assetlinks.json",
            "/.well-known/apple-app-site-association",
        )
        if (url_path.startswith(well_known_prefixes) or url_path in well_known_prefixes) and not any(
            k in compact_res for k in ('"private_key":', '"client_secret":', '"password":')
        ):
            return True, "Public-by-design OIDC/JWKS/app-association discovery metadata"
        if "/wp-json/wp/v2/" in url_path and not any(
            k in compact_res for k in ('"email":', '"password":', '"private_key":', '"secret":', '"token":')
        ):
            return True, "Public WordPress /wp-json/wp/v2/ REST metadata without emails or secrets"
        if any(m in url_path for m in ("/api/v1/tickers", "/api/v1/orderbook", "/api/v3/ticker", "/api/v1/markets")) and not any(
            k in compact_res for k in ('"email":', '"password":', '"private_key":', '"ssn":', '"client_secret":')
        ):
            return True, "Public market ticker/orderbook endpoint"
        if is_public_blockchain_or_ticker_json(raw_res_ev, finding.get("url") or ""):
            return True, "Public on-chain blockchain/mirror-node ledger response without off-chain PII or private keys"
        vault_secret_kw = ('"email":', '"password":', '"secret":', '"token":', '"private_key":', '"api_key":', '"access_token":')
        if (
            '"initialized":' in compact_res
            and '"sealed":' in compact_res
            and '"standby":' in compact_res
            and not any(k in compact_res for k in vault_secret_kw)
        ):
            return True, "HashiCorp Vault public /sys/health status payload without credentials or secrets"
        if '"csrftokenvalue"' in compact_res or '"password":{"enabled":' in compact_res or ('"password":{"' in compact_res and '"oidc":{' in compact_res):
            return True, "Pre-login guest CSRF or auth method boolean config, not credential exposure"
        non_token_pii_kw = ('"email":', '"phone":', '"phone_number":', '"ssn":', '"iban":', '"password":', '"client_secret":', '"private_key":')
        if is_public_guest_jwt(raw_res_ev) and not any(k in compact_res for k in non_token_pii_kw):
            return True, "Public/anonymous guest JWT token (non-privileged client scope), not credential exposure"
        profile_pii_kw = ('"email":', '"phone":', '"phone_number":', '"password":', '"secret":', '"token":', '"ssn":', '"iban":', '"address":', '"is_admin":', '"isadmin":', '"role":')
        if any(m in compact_res for m in ('"users":', '"unique_name":', '"avatar":', '"icon":')) and not any(k in compact_res for k in profile_pii_kw):
            return True, "Public social user profile list without email, phone, token, or private PII"

    if ftype == "cloud-exposure":
        compact_res = re.sub(r"\s+", "", res_ev)
        if compact_res.endswith('{"remote_config":true}') or '"remote_config":true' in compact_res and len(compact_res.split("\n\n", 1)[-1]) < 45:
            return True, "Public client-side remote_config boolean flag in Firebase"

    if ftype == "exposure":
        body_part = res_ev.split("\n\n", 1)[-1].lstrip() if "\n\n" in res_ev else res_ev.lstrip()
        if body_part.startswith("<!doctype html") or body_part.startswith("<html"):
            return True, "HTML catch-all page returned for configuration exposure check"

    return False, ""


def _fallback_draft(finding: dict) -> dict:
    """Build a structured report draft deterministically when Groq API is unavailable."""
    ftype = finding.get("type", "finding")
    prog = finding.get("program", "target")
    url = finding.get("url", "")
    sev = finding.get("severity_hint", "medium").lower()
    evidence = finding.get("evidence", "")

    titles = {
        "exposure": f"Sensitive Configuration / State Exposure on {url}",
        "service-exposure": f"Unauthenticated Internal Service / Dashboard Exposed on {url}",
        "takeover": f"Subdomain Takeover via Dangling Claimable CNAME on {finding.get('host', url)}",
        "js-secret": f"Hardcoded Credential / Secret Exposed in JavaScript Bundle on {prog}",
        "cors": f"Misconfigured CORS Allowing Arbitrary Origin with Credentials on {url}",
        "graphql": f"Exposed GraphQL Introspection and Schema Operations on {url}",
        "sourcemap": f"Exposed Production JavaScript SourceMap on {url}",
        "host-change": f"Previously Restricted Endpoint Transitioned to Public 200 OK on {url}",
        "unauth-api": f"Unauthenticated Sensitive API Data Exposure on {url}",
        "cloud-takeover": f"Unclaimed S3 Cloud Bucket Referenced in Active JavaScript Bundle ({url})",
        "cloud-exposure": f"Publicly Accessible Cloud Storage / Firebase Database Referenced in JS ({url})",
        "supply-chain-script": f"Hijackable External Script Import (<script src>) on In-Scope Page ({url})",
        "dependency-confusion": f"Unclaimed Public NPM Package Referenced in Exposed Build Metadata ({url})",
        "code-audit": f"Static Code Security Defect Introduced in Commit on {finding.get('host', prog)}",
        "code-secret": f"Hardcoded Credential Committed to Public Repository on {finding.get('host', prog)}",
    }
    impacts = {
        "exposure": (
            "Unauthenticated access to configuration or runtime state files can expose "
            "environment secrets, internal endpoints, and service credentials."
        ),
        "service-exposure": (
            "An internal engineering service, telemetry store, or container registry is accessible "
            "without authentication, leaking internal infrastructure, metadata, or secrets."
        ),
        "takeover": (
            "An external actor can register the abandoned upstream cloud resource and "
            "serve arbitrary content under the legitimate subdomain, enabling phishing and cookie-scope abuse."
        ),
        "js-secret": (
            "Credentials embedded in client-side JavaScript bundles are accessible to any user "
            "and can be used to access third-party APIs or internal backend services."
        ),
        "cors": (
            "Reflecting arbitrary origins with Access-Control-Allow-Credentials: true allows "
            "cross-origin websites to read authenticated responses from victim sessions."
        ),
        "graphql": (
            "Publicly enabled GraphQL introspection reveals internal queries, mutations, and object fields "
            "that expand the attack surface for authorization testing."
        ),
        "sourcemap": (
            "Exposed source maps allow full reconstruction of unminified frontend source code, "
            "internal comments, and private API contract logic."
        ),
        "host-change": (
            "An endpoint that previously enforced access restrictions (401/403/404 or auth redirect) "
            "now responds with 200 OK and should be verified for broken access control."
        ),
        "unauth-api": (
            "An internal or private API route discovered via JavaScript bundle analysis responds with "
            "200 OK and returns sensitive JSON data without requiring authentication."
        ),
        "cloud-takeover": (
            "An active JavaScript bundle loads or references an AWS S3 bucket that returns NoSuchBucket. "
            "An external actor can claim the bucket name in AWS and serve attacker-controlled assets or scripts to application users."
        ),
        "cloud-exposure": (
            "A cloud storage bucket or Firebase Realtime Database referenced by the frontend bundle allows "
            "unauthenticated directory listing or JSON data read access."
        ),
        "supply-chain-script": (
            "An in-scope web page loads an external JavaScript file from an expired/unregistered domain, "
            "unclaimed cloud bucket, or dangling claimable CNAME, allowing third-party script takeover (Stored XSS)."
        ),
        "dependency-confusion": (
            "Exposed package metadata or source maps reference an unscoped internal npm package name that does not exist "
            "on the public npm registry, creating a supply-chain dependency confusion risk during CI/CD builds."
        ),
        "code-audit": (
            "A recent commit in an in-scope source repository modifies security-sensitive logic in a way that "
            "weakens access control, input validation, or cryptographic verification."
        ),
        "code-secret": (
            "A backend credential or service token was committed to a public in-scope repository, exposing "
            "associated infrastructure or third-party integrations until revoked and rotated."
        ),
    }
    remediations = {
        "exposure": "Block public access to dotfiles, `.git`, `/actuator`, and debug endpoints at the reverse proxy / web server layer and rotate any exposed credentials.",
        "service-exposure": "Restrict the management/telemetry service behind VPN or SSO/authentication immediately and verify no secrets or sensitive logs were leaked.",
        "takeover": "Remove the dangling CNAME record from DNS immediately or reclaim the upstream cloud resource name.",
        "js-secret": "Revoke and rotate the exposed credential immediately, remove it from frontend bundles, and route sensitive requests through a backend proxy.",
        "cors": "Replace dynamic Origin reflection with a strict allowlist of trusted origins when `Access-Control-Allow-Credentials: true` is enabled.",
        "graphql": "Disable GraphQL introspection in production environments unless explicitly required for public APIs, and enforce field-level authorization.",
        "sourcemap": "Disable `.js.map` generation or restrict access to source map files in production deployments.",
        "host-change": "Verify that authentication and role-based access controls are properly enforced on the newly accessible host.",
        "unauth-api": "Enforce authentication and role-based authorization checks on the exposed API endpoint before returning any internal or user data.",
        "cloud-takeover": "Remove references to the decommissioned S3 bucket from the frontend bundle or re-create and lock down the bucket in AWS.",
        "cloud-exposure": "Restrict S3 bucket ACLs / bucket policies to disable public ListBucket access, or configure Firebase Security Rules to require authentication.",
        "supply-chain-script": "Remove the dead/abandoned <script src> tag immediately, self-host required scripts, and enforce Subresource Integrity (SRI) + strict CSP script-src.",
        "dependency-confusion": "Reserve internal package names under a private scoped npm organization (@company/pkg), remove exposed package.json/sourcemaps from public web roots, and pin private registry routing in .npmrc.",
        "code-audit": "Fix the vulnerable code path identified in the commit diff, restore strict authorization/input validation, and add a regression unit test covering the boundary condition.",
        "code-secret": "Revoke and rotate the committed credential immediately, remove secrets from source files, load them via environment/secret manager, and enable GitHub secret scanning push protection.",
    }

    return {
        "verdict": "VALID",
        "confidence_score": 85 if finding.get("confidence") == "verified-live" else (80 if finding.get("confidence") == "strong" else 70),
        "title": titles.get(ftype, f"Security Finding ({ftype}) on {url}"),
        "severity": sev if sev in ("critical", "high", "medium", "low") else "medium",
        "summary": (
            f"During automated non-destructive reconnaissance on `{prog}`, NOVA detected a `{ftype}` "
            f"issue affecting `{url}`. Verification evidence: {evidence}"
        ),
        "technical_analysis": (
            f"The endpoint `{url}` returned verifiable evidence matching `{ftype}` criteria "
            f"while passing anti-catch-all and false-positive checks.\n\nDetails: {evidence}"
        ),
        "steps_to_reproduce": [
            f"1. Confirm `{url}` is listed as in-scope on the `{prog}` program policy page.",
            f"2. Open `{url}` in a clean Private/Incognito browser session or send a standard non-destructive HTTP/DNS request as shown in the Evidence section below.",
            f"3. Observe the verified behavior: {evidence}",
            f"4. Recommended manual step: {finding.get('next', 'Verify impact manually before submitting.')}",
        ],
        "impact": impacts.get(ftype, "Potential unauthorized information disclosure or access control weakness."),
        "remediation": remediations.get(ftype, "Restrict access to the affected resource and review configuration."),
    }


def _eligible_for_fallback(finding: dict) -> bool:
    """Only allow deterministic fallback reports for strong direct-impact bug categories."""
    if finding.get("type") == "code-audit":
        return False
    return (
        finding.get("confidence") in ("strong", "verified-live")
        and finding.get("type") in DIRECT_IMPACT_TYPES
    )


def _parse_llm_response(resp_json: dict, required_key: str | None = "verdict") -> dict | None:
    """Extract and parse a JSON object from an OpenAI-compatible chat response."""
    try:
        choices = resp_json.get("choices") or []
        if not choices:
            return None
        content = (choices[0].get("message") or {}).get("content")
        if not content:
            return None
        text = str(content).strip()
        match = re.search(r"\{.*\}", text, re.DOTALL)
        parsed = json.loads(match.group(0) if match else text)
        if not isinstance(parsed, dict):
            return None
        if required_key and required_key not in parsed:
            return None
        return parsed
    except Exception:
        return None


def _query_llm_providers(
    prompt: str,
    max_tokens: int = 1500,
    fast: bool = False,
    required_key: str | None = "verdict",
) -> dict | None:
    """Query active NVIDIA NIM models (30B Lightning for fast hunting, 120B Super for validation)."""
    req_timeout = 12 if fast else 25
    nvidia_key = os.environ.get("NVIDIA_API_KEY", "").strip()
    if not nvidia_key:
        return None

    override_model = os.environ.get("NOVA_NVIDIA_MODEL", "").strip()
    base_models = HUNTER_NVIDIA_MODELS if fast else VALIDATOR_NVIDIA_MODELS
    candidates: list[str] = []
    if override_model:
        candidates.append(override_model)
    for m in base_models:
        if m not in candidates:
            candidates.append(m)

    for nv_model in candidates:
        try:
            resp = requests.post(
                NVIDIA_API_URL,
                headers={
                    "Authorization": f"Bearer {nvidia_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": nv_model,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.1,
                    "max_tokens": max_tokens,
                    "response_format": {"type": "json_object"},
                    "chat_template_kwargs": {"enable_thinking": False},
                },
                timeout=req_timeout,
            )
            if resp.status_code == 200:
                parsed = _parse_llm_response(resp.json(), required_key=required_key)
                if parsed is not None:
                    return parsed
        except Exception:
            continue

    return None


_UNSAFE_ACTION_KW = ("delete", "remove", "reset", "logout", "drop", "destroy", "revoke")
_LEADING_HOST_VAR_RE = re.compile(r"^(?:\$\{[^}]+\}|\{[a-zA-Z0-9_.]+\})(?=/)")


def _has_ai_credentials() -> bool:
    return bool(os.environ.get("NVIDIA_API_KEY", "").strip())


def _sanitize_endpoint(ep: str) -> str | None:
    if not isinstance(ep, str):
        return None
    s = _LEADING_HOST_VAR_RE.sub("", ep.strip())
    if not s or len(s) > 160 or any(c in s for c in (" ", "'", '"', "<", ">", "\n", "\r")):
        return None
    if not (s.startswith("/") or s.startswith(("http://", "https://"))):
        return None
    low = s.lower()
    if any(kw in low for kw in _UNSAFE_ACTION_KW):
        return None
    return s


def ai_hunt_js_bundle(
    js_url: str,
    snippet_text: str,
    program: str = "",
    scope_roots: list[str] | None = None,
) -> dict:
    """Ask AI to actively reconstruct GET endpoints, in-scope subdomains, and real secrets from JS snippets."""
    empty = {"endpoints": [], "subdomains": [], "secrets": []}
    if not snippet_text or not snippet_text.strip() or not _has_ai_credentials():
        return empty

    roots = [r.lower().lstrip("*.").strip(".") for r in (scope_roots or []) if r]
    prompt = (
        "You are an automated Read-Only Bug Bounty JS Hunter.\n"
        f"Program: {program or 'target'} | In-scope root domains: {', '.join(roots[:8]) or 'same origin'}\n"
        f"Source JS URL: {js_url}\n\n"
        "Analyze the JavaScript code snippets below and extract ONLY concrete, non-destructive targets:\n"
        "1. 'endpoints': up to 10 read-only GET API routes or full URLs reconstructed from variables/concatenation/template literals (replace path parameters like :id or {id} with 1 or me; never include destructive delete/reset/logout actions).\n"
        "2. 'subdomains': up to 10 in-scope subdomains referenced anywhere in the snippets.\n"
        "3. 'secrets': up to 3 genuine leaked backend/service credentials or high-privilege tokens (STRICTLY EXCLUDE client-side telemetry/analytics keys such as PostHog phc_, Raygun rg4js, Dreamdata writeKey, Amplitude apiKey/experimentKey, Segment, Mixpanel, GTM, Sentry DSN, Datadog RUM, or public placeholders) as {\"name\": \"...\", \"value\": \"...\"}.\n\n"
        "Return ONLY raw JSON: {\"endpoints\": [...], \"subdomains\": [...], \"secrets\": [...]}\n\n"
        f"SNIPPETS:\n{snippet_text[:3500]}"
    )
    parsed = _query_llm_providers(prompt, max_tokens=700, fast=True, required_key=None)
    if not parsed:
        return empty

    endpoints: list[str] = []
    for raw in (parsed.get("endpoints") or [])[:12]:
        clean = _sanitize_endpoint(raw)
        if clean and clean not in endpoints:
            endpoints.append(clean)
        if len(endpoints) >= 10:
            break

    subdomains: list[str] = []
    for raw in (parsed.get("subdomains") or [])[:15]:
        if not isinstance(raw, str):
            continue
        h = raw.strip().lower().rstrip(".")
        if not h or " " in h or "/" in h:
            continue
        if roots and not any(h == r or h.endswith("." + r) for r in roots):
            continue
        if h not in subdomains:
            subdomains.append(h)
        if len(subdomains) >= 10:
            break

    secrets: list[dict] = []
    for item in (parsed.get("secrets") or [])[:5]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "AI-detected secret").strip()[:60]
        val = str(item.get("value") or "").strip()
        if len(val) >= 16 and not is_public_client_key(name, val):
            secrets.append({"name": name, "value": val})
        if len(secrets) >= 3:
            break

    return {"endpoints": endpoints, "subdomains": subdomains, "secrets": secrets}


def ai_suggest_host_paths(program: str, hosts_meta: list[dict]) -> dict[str, list[str]]:
    """Fingerprint up to 4 live hosts in one batch and predict read-only GET API/config paths."""
    if not hosts_meta or not _has_ai_credentials():
        return {}

    compact = []
    for item in hosts_meta[:4]:
        compact.append(
            {
                "host": str(item.get("host", "")),
                "http_status": item.get("http_status"),
                "title": str(item.get("title") or "")[:80],
                "server": str(item.get("server") or "")[:60],
                "body_head": str(item.get("body_head") or "")[:240],
            }
        )
    prompt = (
        "You are an automated Read-Only Bug Bounty Recon Strategist.\n"
        f"Program: {program}\n"
        "Fingerprint each host below from its status, title, Server header, and body snippet, and predict up to 4 high-value, strictly read-only GET paths to check for unauthenticated API/config/schema leaks (e.g., /api/v1/users, /api/v1/config, /v2/keys, /realms/master/.well-known/openid-configuration, /api/swagger.json). Never suggest destructive paths.\n"
        "Return ONLY raw JSON mapping hostname -> array of path strings starting with '/'.\n\n"
        f"HOSTS:\n{json.dumps(compact, ensure_ascii=False)}"
    )
    parsed = _query_llm_providers(prompt, max_tokens=600, fast=True, required_key=None)
    if not parsed:
        return {}

    out: dict[str, list[str]] = {}
    valid_hosts = {c["host"] for c in compact if c["host"]}
    for host, paths in parsed.items():
        if host not in valid_hosts or not isinstance(paths, list):
            continue
        cleaned: list[str] = []
        for p in paths[:6]:
            s = _sanitize_endpoint(p)
            if s and s.startswith("/") and len(s) <= 120 and s not in cleaned:
                cleaned.append(s)
            if len(cleaned) >= 4:
                break
        if cleaned:
            out[host] = cleaned
    return out


def ai_classify_json_response(url: str, body_excerpt: str) -> tuple[bool, str]:
    """Use AI to classify whether an unauthenticated 200 OK JSON body leaks sensitive data."""
    if not _has_ai_credentials() or len((body_excerpt or "").strip()) < 40:
        return False, ""

    prompt = (
        "You are a Security Triage Analyst classifying an unauthenticated HTTP 200 JSON response.\n"
        f"URL: {url}\n"
        "Decide if this response leaks sensitive private/internal/user data (PII, emails, credentials, tokens, internal config, tenant/user records, permission dumps) vs harmless public metadata (translations, locales, public UI flags, public marketing catalog).\n"
        'Return ONLY JSON: {"is_sensitive": true/false, "confidence_score": 0 to 100, "evidence_summary": "short summary"}\n\n'
        f"JSON EXCERPT:\n{body_excerpt[:800]}"
    )
    parsed = _query_llm_providers(prompt, max_tokens=250, fast=True, required_key=None)
    if not parsed:
        return False, ""
    try:
        is_sens = bool(parsed.get("is_sensitive") is True)
        score = int(parsed.get("confidence_score") or 0)
        summary = str(parsed.get("evidence_summary") or "").strip()[:180]
        if is_sens and score >= 80:
            return True, summary or "AI classified response as leaking sensitive unauthenticated data"
    except Exception:
        pass
    return False, ""


def _adversarial_skeptic_check(finding: dict, draft: dict) -> tuple[bool, str]:
    """Run an adversarial HackerOne Senior Triager second pass (7-Question Gate) against high-FP categories."""
    ftype = finding.get("type", "")
    is_code_review = ftype in ("code-audit", "code-secret")
    min_conf = 88 if ftype == "code-audit" else 85
    h1_ctx = finding.get("h1_context") or {}
    skeptic_ctx = {
        "type": ftype,
        "url": finding.get("url", ""),
        "host": finding.get("host", ""),
        "file_path": finding.get("file_path", ""),
        "evidence": finding.get("evidence", ""),
        "request_evidence": (finding.get("request_evidence") or "")[:600],
        "response_evidence": (finding.get("response_evidence") or "")[:2400 if is_code_review else 1400],
        "proposed_title": draft.get("title", ""),
        "proposed_impact": draft.get("impact", ""),
        "h1_policy_exclusions": str(h1_ctx.get("out_of_scope_excerpt") or "")[:900],
        "h1_related_disclosures": [
            {"title": d.get("title", ""), "severity": d.get("severity", ""), "url": d.get("url", "")}
            for d in (h1_ctx.get("related_disclosures") or [])[:5]
        ],
    }
    seven_q_gate = (
        "APPLY THE 7-QUESTION TRIAGE GATE (fail ANY question -> accept_for_bounty=false):\n"
        "Q1 (Concrete Proof): Does the raw evidence show a concrete, reproducible security flaw right now?\n"
        "Q2 (Policy Acceptance): Is this bug class/asset free from exclusions in h1_policy_exclusions?\n"
        "Q3 (In-Scope Production Asset): Is the root cause an in-scope production asset/codebase rather than third-party SaaS or excluded dev/test?\n"
        "Q4 (No Admin Prerequisite): Does it work without requiring privileged admin/insider access?\n"
        "Q5 (Not Known/Duplicate): Is it distinct from documented intended behavior and not an obvious duplicate of h1_related_disclosures?\n"
        "Q6 (Real Impact): Is the security impact concrete Medium/High/Critical rather than theoretical or informational?\n"
        "Q7 (Clean Evidence): Does the evidence substantiate the claim without fabricated details?\n\n"
    )
    if is_code_review:
        skeptic_prompt = (
            "You are a notoriously strict Senior HackerOne Application Security Triager reviewing a static commit code-audit submission.\n"
            "Your default stance is N/A or Informative unless the unified diff directly and unambiguously demonstrates a real security defect or live leaked credential.\n\n"
            + seven_q_gate
            + "REJECT (accept_for_bounty=false) if ANY of the following is true:\n"
            "1. is_public_by_design=true: The finding is an intentional public config/key, test/fixture/example/documentation snippet, CLI/build helper, excluded by h1_policy_exclusions, or non-security refactoring.\n"
            "2. relies_on_unproven_speculation=true: The issue depends on unseen callers, upstream middleware, or unshown sanitizers outside the diff that could already enforce validation/auth; OR it is merely a defensive hardening/best-practice suggestion without a concrete vulnerable code path clearly visible in the diff lines.\n\n"
            "Return ONLY valid JSON:\n"
            "{\n"
            '  "is_public_by_design": true or false,\n'
            '  "relies_on_unproven_speculation": true or false,\n'
            '  "accept_for_bounty": true or false,\n'
            '  "triager_confidence": 0 to 100,\n'
            '  "na_reason": "concise reason if rejected else empty string"\n'
            "}\n\n"
            f"DRAFT REVIEW DATA:\n{json.dumps(skeptic_ctx, ensure_ascii=False)}"
        )
    else:
        skeptic_prompt = (
            "You are a notoriously strict Senior HackerOne Security Triager reviewing a draft submission.\n"
            "Your default stance is N/A or Informative unless the raw HTTP/DNS response proves concrete, unauthenticated, non-public impact.\n\n"
            + seven_q_gate
            + "REJECT (accept_for_bounty=false) if EITHER is true:\n"
            "1. is_public_by_design=true: The exposed data is intentionally public by design or explicitly excluded in h1_policy_exclusions (e.g., non-custodial crypto/blockchain mirror-node or RPC on-chain balances/public keys/stakes, public crypto market tickers/assets, WordPress /wp-json/wp/v2/ author slugs without emails, OIDC/JWKS /.well-known/ discovery, pre-login auth discovery, health checks, anonymous telemetry/guest tokens, public client-side SDK/publishable keys, or CORS reflection on a public root/documentation stub or Authorization-header API where only CDN/WAF cookies such as __cf_bm/_cfuvid/AWSALB appear).\n"
            "2. relies_on_unproven_speculation=true: The proposed impact claims account impersonation, auth bypass, or private data access when the actual response_evidence contains zero off-chain user PII, zero verified private credentials, and zero proven unauthorized action.\n\n"
            "Return ONLY valid JSON:\n"
            "{\n"
            '  "is_public_by_design": true or false,\n'
            '  "relies_on_unproven_speculation": true or false,\n'
            '  "accept_for_bounty": true or false,\n'
            '  "triager_confidence": 0 to 100,\n'
            '  "na_reason": "concise reason if rejected else empty string"\n'
            "}\n\n"
            f"DRAFT REVIEW DATA:\n{json.dumps(skeptic_ctx, ensure_ascii=False)}"
        )
    res = _query_llm_providers(
        skeptic_prompt,
        max_tokens=500,
        fast=False,
        required_key="accept_for_bounty",
    )
    if not isinstance(res, dict):
        return False, "Adversarial skeptic check timed out or returned malformed verdict"
    try:
        conf = int(res.get("triager_confidence") or 0)
    except Exception:
        conf = 0
    is_pub = bool(res.get("is_public_by_design"))
    is_spec = bool(res.get("relies_on_unproven_speculation"))
    accepted = bool(res.get("accept_for_bounty") is True)
    if is_pub or is_spec or not accepted or conf < min_conf:
        reason = str(res.get("na_reason") or "").strip() or (
            f"rejected by skeptic check (public={is_pub}, speculative={is_spec}, conf={conf})"
        )
        return False, reason
    return True, ""


def validate_and_draft_report(finding: dict) -> dict | None:
    """
    Validate a candidate finding via deterministic rules + adversarial dual-pass AI (if configured).
    Returns a report draft dict if VALID, or None if rejected as a FALSE_POSITIVE.
    """
    is_fp, reason = deterministic_fp_check(finding)
    if is_fp:
        finding["_rejection_reason"] = reason
        return None

    h1_ctx = None
    try:
        h1_ctx = fetch_h1_triage_context(finding)
    except Exception:
        h1_ctx = None
    if isinstance(h1_ctx, dict):
        finding["h1_context"] = h1_ctx
        if h1_ctx.get("is_open_paid") is False:
            finding["_rejection_reason"] = (
                f"HackerOne program '{h1_ctx.get('handle', finding.get('program', ''))}' "
                f"is not open for paid bounties (state={h1_ctx.get('submission_state')}, "
                f"bounties={h1_ctx.get('offers_bounties')})"
            )
            return None

    if not _has_ai_credentials():
        if _eligible_for_fallback(finding):
            fb = _fallback_draft(finding)
            if str(fb.get("severity") or "").lower() not in ALLOWED_REPORT_SEVERITIES:
                finding["_rejection_reason"] = (
                    f"Severity '{fb.get('severity')}' below minimum threshold (medium/high/critical)"
                )
                return None
            return fb
        finding["_rejection_reason"] = "Fallback rejected non-direct or medium-confidence finding"
        return None

    ftype = finding.get("type", "")
    is_code_audit = ftype == "code-audit"
    payload_ctx = {
        "program": finding.get("program", ""),
        "type": ftype,
        "url": finding.get("url", ""),
        "host": finding.get("host", ""),
        "file_path": finding.get("file_path", ""),
        "evidence": finding.get("evidence", ""),
        "request_evidence": (finding.get("request_evidence") or "")[:900],
        "response_evidence": (finding.get("response_evidence") or "")[:3600 if is_code_audit else 1500],
        "added_routes": finding.get("added_routes", [])[:15],
        "added_ops": finding.get("added_ops", [])[:15],
        "h1_policy_exclusions": str((h1_ctx or {}).get("out_of_scope_excerpt") or "")[:900],
        "h1_related_disclosures": [
            {"title": d.get("title", ""), "severity": d.get("severity", ""), "url": d.get("url", "")}
            for d in ((h1_ctx or {}).get("related_disclosures") or [])[:5]
        ],
    }

    if is_code_audit:
        prompt = (
            "You are a Principal Defensive Application Security Code Reviewer auditing a public git commit diff from an authorized open-source security program.\n"
            "Evaluate ONLY the concrete source-code unified diff in CANDIDATE DATA.\n\n"
            "STRICT STATIC CODE REVIEW RULES:\n"
            "1. REJECT AS FALSE_POSITIVE if:\n"
            "   - The concern is hypothetical or depends on unseen callers, upstream middleware, or unshown validation outside the diff.\n"
            "   - The file is test, mock, example, documentation, build tooling, or local-only CLI code without security boundary impact.\n"
            "   - The diff already contains safe guards (parameterized queries, allowlists, ownership checks, safe parsers) or is simply a harmless refactor.\n"
            "   - The observation is only a low-severity hardening tip, code-style preference, or theoretical DoS.\n"
            "2. MARK AS VALID ONLY when the unified diff directly and unambiguously introduces or exposes a concrete Medium/High/Critical security flaw (such as removed/broken access control or authorization checks, unsafe SQL/command construction on untrusted parameters, path traversal or archive extraction without boundary checks, unsafe deserialization, missing cryptographic/webhook signature verification, or a clear smart-contract authorization/accounting defect).\n"
            "3. Ground every statement strictly in the diff lines present in CANDIDATE DATA. Never invent unseen files, functions, or CVEs.\n"
            "4. If VALID, write a defensive code-review report with root-cause analysis referencing the exact file and diff lines, safe local code-level verification steps (e.g., code path trace or unit-test verification), concrete security impact, and a clear code-level remediation fix.\n\n"
            "Return ONLY valid JSON matching this schema:\n"
            "{\n"
            '  "public_by_design_check": "check whether behavior is intended or non-security refactoring",\n'
            '  "proven_without_speculation": true or false,\n'
            '  "verdict": "VALID" or "FALSE_POSITIVE",\n'
            '  "confidence_score": 0 to 100,\n'
            '  "rejection_reason": "reason if FALSE_POSITIVE else empty string",\n'
            '  "title": "Concise defensive security report title",\n'
            '  "severity": "critical|high|medium|low",\n'
            '  "summary": "Executive summary of the code defect",\n'
            '  "technical_analysis": "Root-cause analysis referencing exact file and changed diff lines",\n'
            '  "steps_to_reproduce": ["1. Review commit...", "2. Trace vulnerable path / run safe local unit check..."],\n'
            '  "impact": "Concrete security impact",\n'
            '  "remediation": "Actionable code-level fix and regression test recommendation"\n'
            "}\n\n"
            f"CANDIDATE DATA:\n{json.dumps(payload_ctx, ensure_ascii=False)}"
        )
    else:
        prompt = (
            "You are a Principal Bug Bounty Triage Auditor.\n"
            "Evaluate the following candidate security finding and its raw HTTP/DNS evidence.\n\n"
            "STRICT VALIDATION RULES:\n"
            "1. REJECT AS FALSE_POSITIVE if:\n"
            "   - The response is a generic HTML page, SPA catch-all, login redirect, or 403/401 WAF block.\n"
            "   - A secret/key is a public client-side placeholder, dummy/example key, sourcemap node_modules package/filesystem hash string resembling a token prefix, public X/Twitter web-client Bearer token (Bearer AAAAA... on twimg.com/x.com/twitter.com or for /1.1/guest/activate.json), or intentional frontend telemetry/analytics key (PostHog phc_, Raygun rg4js, Dreamdata writeKey, Amplitude apiKey/experimentKey, Segment, Mixpanel, Sentry DSN, GTM, third-party UI library artifact).\n"
            "   - An unauth-api endpoint is merely pre-login UI discovery (such as /authmethods returning enabled providers like password: {enabled: true}, /pixel-auth telemetry tokens, or Craft CMS /actions/users/session-info guest CSRF tokens), standard unauthenticated health-check/status endpoints (e.g. HashiCorp Vault /v1/sys/health, /healthz, /readyz, version/cluster metadata without leaked secrets), public blockchain mirror-node/RPC/explorer APIs (Hedera /api/v1/accounts, EVM evm_address/public keys/on-chain balances, Bitcoin/Solana RPC), public crypto market tickers/orderbooks, WordPress /wp-json/wp/v2/users without private emails, OIDC/JWKS /.well-known/ endpoints, a public/anonymous guest JWT or identity-less telemetry JWT lacking sub/user_id/email/role/scope claims, a public social user profile list lacking email/phone/tokens, or public config.\n"
            "   - A subdomain takeover points to a non-claimable CDN/ELB, private *.map.fastly.net enterprise map, Freshdesk load balancer, Azure asuid TXT-locked/regional-hash hostname, unverifiable *.cloudapp.azure.com NXDOMAIN without proof of Azure label availability, GitHub Pages 404 on a domain with _github-pages-challenge-* TXT lock or active host-matching TLS certificate (Enterprise Private Pages), Vercel host with _vercel TXT lock, or apex domain without a claimable resource name, or an exposure is generic Go runtime /metrics without internal IPs or secrets.\n"
            "   - A CORS finding only returns a trivial public/documentation JSON stub (e.g. {\"documentation_url\":...}), only sets CDN/WAF bot cookies (__cf_bm, _cfuvid, AWSALB, ak_bmsc), or targets a stateless API-key/Authorization-header API without proving cookie-authenticated access to sensitive user data.\n"
            "   - The finding is only informational/low-impact without meaningful Medium/High/Critical security impact (classify trivial/informational findings as 'low' or 'FALSE_POSITIVE').\n"
            "   - The finding could be intentionally public by design, or impact relies on unproven speculation beyond what the evidence directly proves.\n"
            "2. MARK AS VALID if the evidence shows:\n"
            "   - service-exposure: unauthenticated internal engineering/telemetry/registry/AI services (Elasticsearch, Docker Registry /v2/_catalog, Harbor, Jenkins, Airflow, MLflow, Jupyter, Grafana datasources, Prometheus targets, Consul, Kubernetes API, CouchDB, Ray /api/cluster_status, Traefik /api/http/routers, Argo CD/Workflows, Qdrant /collections, Metabase unfinished setup-token, Ollama /api/tags, ChromaDB /api/v1/collections, Weaviate /v1/schema, Apache Superset /api/v1/dashboard/, Temporal /api/v1/namespaces, Prefect /api/admin/settings, Flowise /api/v1/chatflows, Langflow /api/v1/flows/, vLLM /v1/models, LiteLLM /model/info, ComfyUI /system_stats, Open WebUI unclaimed onboarding, n8n unclaimed owner setup, Dify unclaimed setup, unauthenticated MCP /sse endpoint, Celery Flower /api/workers, Kafka UI /api/clusters, Meilisearch /indexes, Alertmanager /api/v2/alerts, Grafana Loki /loki/api/v1/labels, HashiCorp Nomad /v1/jobs) returning valid non-HTML operational JSON/text.\n"
            "   - Dual-DoH verified claimable dangling CNAME or broken NS delegation (SERVFAIL/REFUSED across independent resolvers with managed DNS provider NS while parent zone resolves).\n"
            "   - Verified structured config/diagnostics exposure (/.env, /.env.staging, /.npmrc with _authToken, /.docker/config.json with auths, /.kube/config, /.git, /actuator/*, /actuator/httptrace, /actuator/httpexchanges, /terraform.tfstate, /WEB-INF/web.xml, /metrics, /appsettings.json, /docker-compose.yml, /.aws/credentials, /telescope/requests) or unclaimed S3 (NoSuchBucket) / first-party open S3, GCS, Azure Blob, DigitalOcean Spaces, Firebase Realtime DB, or Firebase Cloud Storage.\n"
            "   - unauth-api: unauthenticated 200 OK REST, GraphQL, or Supabase PostgREST (missing RLS via public anon key) JSON responses returning real sensitive/internal off-chain user, tenant, or credential records.\n"
            "   - Genuine leaked backend secrets (including code-secret committed to a public in-scope repository, SSR __NEXT_DATA__ token leaks, or verified active PATs/keys for GitHub, Slack, Stripe, SendGrid, OpenAI, Anthropic, OpenRouter, Perplexity, xAI, LangSmith, HuggingFace, Mapbox, Vercel, DigitalOcean, Postman, HubSpot, Notion, Figma, Airtable, Atlassian, Grafana glsa_, PyPI, Supabase PAT/service_role), or stateful CORS reflection with credentials=true.\n"
            "   - supply-chain-script: an in-scope HTML page actively imports an external <script src> from an unclaimed S3/Spaces bucket (NoSuchBucket), dual-DoH dangling claimable CNAME, or dual-DoH NXDOMAIN expired domain (A/NS/SOA all NXDOMAIN).\n"
            "   - dependency-confusion: exposed package.json or first-party sourcemap referencing an unscoped internal package name verified as HTTP 404 on registry.npmjs.org.\n"
            "3. Evaluate strictly from the live HTTP/DNS/JS/commit evidence in CANDIDATE DATA. Never override or dismiss verified live observations using assumptions from pretraining memory, and never invent CVEs or facts not present in the input.\n"
            "4. If VALID, write a clear, professional, ready-to-submit Bug Bounty Report (in English for platform submission, with concise Indonesian notes in steps if helpful).\n\n"
            "Return ONLY valid JSON matching this schema:\n"
            "{\n"
            '  "public_by_design_check": "explicit check whether response could be public by design",\n'
            '  "proven_without_speculation": true or false,\n'
            '  "verdict": "VALID" or "FALSE_POSITIVE",\n'
            '  "confidence_score": 0 to 100,\n'
            '  "rejection_reason": "reason if FALSE_POSITIVE else empty string",\n'
            '  "title": "Concise professional bug report title",\n'
            '  "severity": "critical|high|medium|low",\n'
            '  "summary": "Executive summary of the vulnerability",\n'
            '  "technical_analysis": "Detailed explanation referencing the exact evidence",\n'
            '  "steps_to_reproduce": ["1. Step one...", "2. Step two..."],\n'
            '  "impact": "Concrete security and business impact",\n'
            '  "remediation": "Actionable fix for the engineering team"\n'
            "}\n\n"
            f"CANDIDATE DATA:\n{json.dumps(payload_ctx, ensure_ascii=False)}"
        )

    parsed = _query_llm_providers(prompt)
    if parsed is None:
        if ftype in ("unauth-api", "cloud-exposure", "cors", "code-audit"):
            finding["_rejection_reason"] = "AI validator unavailable; finding requires live AI verification"
            return None
        if _eligible_for_fallback(finding):
            fb = _fallback_draft(finding)
            if str(fb.get("severity") or "").lower() not in ALLOWED_REPORT_SEVERITIES:
                finding["_rejection_reason"] = (
                    f"Severity '{fb.get('severity')}' below minimum threshold (medium/high/critical)"
                )
                return None
            return fb
        finding["_rejection_reason"] = "Fallback rejected non-direct or medium-confidence finding"
        return None

    try:
        verdict = str(parsed.get("verdict", "")).upper()
        score = int(parsed.get("confidence_score") or 0)
    except Exception:
        if ftype in ("unauth-api", "cloud-exposure", "cors", "code-audit"):
            finding["_rejection_reason"] = "AI validator returned malformed output; requires live AI verification"
            return None
        if _eligible_for_fallback(finding):
            fb = _fallback_draft(finding)
            if str(fb.get("severity") or "").lower() not in ALLOWED_REPORT_SEVERITIES:
                finding["_rejection_reason"] = (
                    f"Severity '{fb.get('severity')}' below minimum threshold (medium/high/critical)"
                )
                return None
            return fb
        finding["_rejection_reason"] = "Fallback rejected malformed AI verdict"
        return None

    min_pass1_score = 88 if is_code_audit else 85
    if parsed.get("proven_without_speculation") is False or verdict == "FALSE_POSITIVE" or score < min_pass1_score:
        finding["_rejection_reason"] = parsed.get("rejection_reason") or f"AI score {score} < {min_pass1_score}"
        return None

    fallback = _fallback_draft(finding)
    final_sev = (parsed.get("severity") or fallback["severity"]).lower()
    if final_sev not in ALLOWED_REPORT_SEVERITIES:
        finding["_rejection_reason"] = (
            f"Severity '{final_sev}' below minimum threshold (medium/high/critical)"
        )
        return None
    draft = {
        "verdict": "VALID",
        "confidence_score": score,
        "title": parsed.get("title") or fallback["title"],
        "severity": final_sev,
        "summary": parsed.get("summary") or fallback["summary"],
        "technical_analysis": parsed.get("technical_analysis") or fallback["technical_analysis"],
        "steps_to_reproduce": parsed.get("steps_to_reproduce") or fallback["steps_to_reproduce"],
        "impact": parsed.get("impact") or fallback["impact"],
        "remediation": parsed.get("remediation") or fallback["remediation"],
    }

    if ftype in ("unauth-api", "js-secret", "cloud-exposure", "dependency-confusion", "cors", "code-audit", "code-secret"):
        ok_skeptic, na_reason = _adversarial_skeptic_check(finding, draft)
        if not ok_skeptic:
            finding["_rejection_reason"] = f"Skeptic Triager rejected: {na_reason}"
            return None

    return draft


def render_markdown_report(finding: dict, draft: dict) -> str:
    """Render a complete, ready-to-submit Markdown bug bounty report with raw evidence."""
    prog = finding.get("program", "unknown")
    url = finding.get("url", "")
    ftype = finding.get("type", "")
    sev = draft.get("severity", finding.get("severity_hint", "medium")).upper()
    score = draft.get("confidence_score", 80)
    req_ev = (finding.get("request_evidence") or "").strip()
    res_ev = (finding.get("response_evidence") or "").strip()

    steps = draft.get("steps_to_reproduce") or []
    if isinstance(steps, list):
        steps_text = "\n".join(str(s) for s in steps)
    else:
        steps_text = str(steps)

    lines = [
        f"# {draft.get('title', 'Security Vulnerability Report')}",
        "",
        "## Metadata",
        f"- **Program:** `{prog}`",
        f"- **Category:** `{ftype}`",
        f"- **Severity:** **{sev}**",
        f"- **AI Validation Score:** `{score}/100 (VALIDATED)`",
        f"- **Affected Asset / URL:** `{url}`",
        f"- **Timestamp (UTC):** `{finding.get('first_seen', '')}`",
        "",
        "## Executive Summary",
        draft.get("summary", ""),
        "",
        "## Technical Analysis",
        draft.get("technical_analysis", ""),
        "",
        "## Steps to Reproduce",
        steps_text,
        "",
        "## Proof of Concept / Non-Destructive Evidence",
        f"- **Verification Summary:** `{finding.get('evidence', '')}`",
    ]

    if req_ev:
        lines.extend(
            [
                "",
                "### Request / Lookup",
                "```http",
                req_ev,
                "```",
            ]
        )
    if res_ev:
        lines.extend(
            [
                "",
                "### Response / Output Excerpt",
                "```http",
                res_ev,
                "```",
            ]
        )

    if finding.get("added_routes"):
        lines.extend(
            [
                "",
                "### Newly Added API Routes (JS Diff)",
                "```text",
                "\n".join(finding["added_routes"][:25]),
                "```",
            ]
        )
    if finding.get("added_ops"):
        lines.extend(
            [
                "",
                "### Newly Added GraphQL Operations (JS Diff)",
                "```text",
                "\n".join(finding["added_ops"][:20]),
                "```",
            ]
        )

    h1_ctx = finding.get("h1_context")
    if isinstance(h1_ctx, dict):
        lines.extend(
            [
                "",
                "## HackerOne Live Pre-Submit Check",
                f"- **Program Handle:** `{h1_ctx.get('handle', prog)}` "
                f"(state=`{h1_ctx.get('submission_state', 'unknown')}`, "
                f"offers_bounties=`{h1_ctx.get('offers_bounties')}`)",
            ]
        )
        related = h1_ctx.get("related_disclosures") or []
        if related:
            lines.append("- **Related Disclosed Hacktivity Reports (cek potensi duplicate sebelum submit):**")
            for rel in related[:5]:
                b_str = f" (${rel['bounty']})" if rel.get("bounty") else ""
                lines.append(
                    f"  - [{rel.get('severity', '?').upper()}{b_str}] {rel.get('title', '')} - {rel.get('url', '')}"
                )
        else:
            lines.append("- **Related Disclosed Hacktivity Reports:** Tidak ditemukan laporan publik serupa.")
        exc_excerpt = str(h1_ctx.get("out_of_scope_excerpt") or "").strip()
        if exc_excerpt:
            lines.extend(
                [
                    "",
                    "### Policy Exclusions Excerpt (Live HackerOne)",
                    "```text",
                    exc_excerpt[:700],
                    "```",
                ]
            )

    lines.extend(
        [
            "",
            "## Impact",
            draft.get("impact", ""),
            "",
            "## Remediation",
            draft.get("remediation", ""),
            "",
            "---",
            "*Checklist sebelum klik Submit di platform:*",
            "1. Pastikan URL di atas masuk tabel In-Scope terbaru pada halaman policy program.",
            "2. Buka URL di browser Incognito / terminal untuk mengambil screenshot tambahan bila diminta triager.",
        ]
    )
    return "\n".join(lines) + "\n"


def summarize_findings(findings: list[dict]) -> str | None:
    """Build a concise overview of validated findings for the top of the daily briefing."""
    if not findings:
        return None
    lines = []
    for idx, f in enumerate(findings[:8], start=1):
        title = f.get("report_title") or f.get("evidence", "")[:90]
        score = f.get("ai_score", "-")
        lines.append(
            f"{idx}. [{f.get('severity_hint', '?').upper()} | AI:{score}/100] "
            f"{f.get('program', '?')} ({f.get('type', '?')}): {title}\n"
            f"   URL: {f.get('url', '')}"
        )
    return "\n".join(lines)
