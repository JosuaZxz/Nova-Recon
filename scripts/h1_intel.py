#!/usr/bin/env python3
"""Read-only HackerOne public GraphQL policy & Hacktivity duplicate context checker for NOVA v5.3."""

from __future__ import annotations

import os
import re
from urllib.parse import urlparse

import requests

H1_GRAPHQL_URL = "https://hackerone.com/graphql"
H1_HEADERS = {
    "Content-Type": "application/json",
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
    "Origin": "https://hackerone.com",
    "Referer": "https://hackerone.com/hacktivity",
}

_SYNTHETIC_PROGRAMS = {"", "demo", "target", "test", "test_target", "unknown", "acme", "acme_sec", "sample"}
_POLICY_CACHE: dict[str, dict | None] = {}
_HACKTIVITY_CACHE: dict[tuple[str, str], list[dict]] = {}

_EXCLUSION_HEADING_RE = re.compile(
    r"^(#{1,4}\s*.*?(?:out\s+of\s+scope|exclusion|ineligible|non[- ]?qualifying|"
    r"known\s+issues?|not\s+eligible|do\s+not\s+submit|accepted\s+risk).*)$",
    re.IGNORECASE | re.MULTILINE,
)

_FTYPE_SEARCH_TERMS = {
    "cors": "cors",
    "takeover": "takeover OR subdomain",
    "exposure": "exposure OR config OR actuator OR env",
    "service-exposure": "exposed OR unauthenticated OR dashboard",
    "js-secret": "token OR secret OR key OR credential",
    "code-secret": "token OR secret OR key OR credential",
    "unauth-api": "unauthenticated OR disclosure OR api OR graphql",
    "cloud-takeover": "bucket OR s3 OR takeover",
    "cloud-exposure": "bucket OR s3 OR firebase OR storage",
    "supply-chain-script": "script OR takeover OR hijack",
    "dependency-confusion": "dependency OR npm OR package",
    "code-audit": "authorization OR bypass OR injection OR traversal",
}


def clear_caches() -> None:
    """Clear in-memory HackerOne GraphQL lookup caches."""
    _POLICY_CACHE.clear()
    _HACKTIVITY_CACHE.clear()


def _escape_gql(text: str) -> str:
    return (text or "").replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").replace("\r", " ")


def _post_graphql(query: str, timeout: int = 10) -> dict | None:
    try:
        resp = requests.post(
            H1_GRAPHQL_URL,
            headers=H1_HEADERS,
            json={"query": query},
            timeout=timeout,
        )
        if resp.status_code != 200:
            return None
        payload = resp.json()
        if not isinstance(payload, dict) or payload.get("errors"):
            return None
        data = payload.get("data")
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def extract_policy_exclusions(policy_md: str, max_chars: int = 1200) -> str:
    """Extract concise Out-of-Scope / Exclusions / Known Issues excerpts from a HackerOne policy."""
    if not policy_md:
        return ""
    matches = list(_EXCLUSION_HEADING_RE.finditer(policy_md))
    chunks: list[str] = []
    if matches:
        for m in matches[:3]:
            start = m.start()
            # Capture until the next major heading of equal/higher level or 650 chars.
            tail = policy_md[m.end() : m.end() + 700]
            next_h = re.search(r"\n#{1,3}\s+\S", tail)
            section = policy_md[start : m.end() + (next_h.start() if next_h else len(tail))]
            cleaned = re.sub(r"\n{3,}", "\n\n", section.strip())
            if cleaned:
                chunks.append(cleaned)
    combined = "\n\n".join(chunks).strip()
    if not combined:
        # Fallback: scan lines mentioning explicit exclusions.
        exc_lines = [
            ln.strip()
            for ln in policy_md.splitlines()
            if any(
                kw in ln.lower()
                for kw in ("out of scope", "ineligible", "not eligible", "excluded", "known issue", "no automated")
            )
        ]
        combined = "\n".join(exc_lines[:12]).strip()
    return combined[:max_chars]


def fetch_program_policy(handle: str) -> dict | None:
    """Fetch public live program state, bounty eligibility, and exclusion policy via HackerOne GraphQL."""
    h = (handle or "").strip().lower()
    if not h or not re.fullmatch(r"[a-z0-9_-]{2,64}", h):
        return None
    if h in _POLICY_CACHE:
        return _POLICY_CACHE[h]

    query = (
        f'{{ team(handle: "{_escape_gql(h)}") {{ '
        "handle name submission_state offers_bounties policy "
        "} }"
    )
    data = _post_graphql(query)
    team = (data or {}).get("team")
    if not isinstance(team, dict) or not team.get("handle"):
        _POLICY_CACHE[h] = None
        return None

    state = str(team.get("submission_state") or "").lower()
    offers = bool(team.get("offers_bounties") is True)
    policy_text = str(team.get("policy") or "")
    result = {
        "handle": str(team.get("handle")),
        "name": str(team.get("name") or team.get("handle")),
        "submission_state": state,
        "offers_bounties": offers,
        "is_open_paid": state == "open" and offers,
        "out_of_scope_excerpt": extract_policy_exclusions(policy_text),
    }
    _POLICY_CACHE[h] = result
    return result


def search_related_hacktivity(
    handle: str,
    ftype: str,
    host: str = "",
    file_path: str = "",
    limit: int = 5,
) -> list[dict]:
    """Query public disclosed HackerOne Hacktivity reports for a program and finding category."""
    h = (handle or "").strip().lower()
    if not h or not re.fullmatch(r"[a-z0-9_-]{2,64}", h):
        return []

    term = _FTYPE_SEARCH_TERMS.get(ftype, "disclosure OR bypass")
    if ftype == "code-audit" and file_path:
        stem = re.sub(r"[^a-zA-Z0-9]+", " ", file_path.rsplit("/", 1)[-1].rsplit(".", 1)[0]).strip()
        if len(stem) >= 4:
            term = f"{stem} OR {term}"
    elif host and ftype in ("takeover", "exposure", "cors", "unauth-api"):
        clean_host = urlparse(f"https://{host}").hostname or host
        if clean_host and "." in clean_host and "/" not in clean_host:
            term = f'"{clean_host}" OR ({term})'

    cache_key = (h, f"{ftype}|{term[:60]}")
    if cache_key in _HACKTIVITY_CACHE:
        return _HACKTIVITY_CACHE[cache_key][:limit]

    qstr = _escape_gql(f"({term}) AND team_handle:{h}")
    query = (
        f'{{ search(index: CompleteHacktivityReportIndex, query_string: "{qstr}", first: {min(max(1, limit), 10)}) {{ '
        "nodes { ... on HacktivityDocument { "
        "severity_rating total_awarded_amount cwe report { _id title url } "
        "} } } }"
    )
    data = _post_graphql(query)
    nodes = ((data or {}).get("search") or {}).get("nodes") or []
    out: list[dict] = []
    seen_urls: set[str] = set()
    for node in nodes:
        if not isinstance(node, dict):
            continue
        rep = node.get("report") or {}
        url = str(rep.get("url") or "").strip()
        title = str(rep.get("title") or "").strip()
        if not title or not url or url in seen_urls:
            continue
        seen_urls.add(url)
        out.append(
            {
                "title": title[:160],
                "url": url,
                "severity": str(node.get("severity_rating") or "none").lower(),
                "bounty": node.get("total_awarded_amount"),
                "cwe": str(node.get("cwe") or "")[:80],
            }
        )
        if len(out) >= limit:
            break

    _HACKTIVITY_CACHE[cache_key] = out
    return out


def fetch_h1_triage_context(finding: dict) -> dict | None:
    """Gather live HackerOne policy eligibility and related disclosed Hacktivity reports for pre-submit triage."""
    if os.environ.get("NOVA_SKIP_H1_INTEL", "").strip() == "1":
        return None
    prog = str(finding.get("program") or "").strip().lower()
    if prog in _SYNTHETIC_PROGRAMS:
        return None

    policy_info = fetch_program_policy(prog)
    related = search_related_hacktivity(
        handle=prog,
        ftype=str(finding.get("type") or ""),
        host=str(finding.get("host") or ""),
        file_path=str(finding.get("file_path") or ""),
        limit=5,
    )
    if policy_info is None and not related:
        return None
    return {
        "handle": (policy_info or {}).get("handle") or prog,
        "submission_state": (policy_info or {}).get("submission_state") or "unknown",
        "offers_bounties": (policy_info or {}).get("offers_bounties"),
        "is_open_paid": (policy_info or {}).get("is_open_paid"),
        "out_of_scope_excerpt": (policy_info or {}).get("out_of_scope_excerpt") or "",
        "related_disclosures": related,
    }
