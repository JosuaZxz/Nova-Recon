#!/usr/bin/env python3
"""Sync paid wildcard bug bounty scopes and official exclusions from bounty-targets-data."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import time
from urllib.parse import urlparse

import requests

from scope_guard import DOMAIN_RE, WILDCARD_RE, audit_target_file

FEEDS = {
    "hackerone": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackerone_data.json",
    "bugcrowd": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/bugcrowd_data.json",
    "yeswehack": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/yeswehack_data.json",
    "intigriti": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/intigriti_data.json",
}

# Never allow multi-tenant cloud or hosting suffixes as wildcard includes.
SHARED_HOSTING_SUFFIXES = (
    "amazonaws.com",
    "cloudfront.net",
    "herokuapp.com",
    "herokussl.com",
    "github.io",
    "githubusercontent.com",
    "gitlab.io",
    "bitbucket.io",
    "vercel.app",
    "netlify.app",
    "pages.dev",
    "workers.dev",
    "azurewebsites.net",
    "cloudapp.azure.com",
    "blob.core.windows.net",
    "firebaseapp.com",
    "firebaseio.com",
    "web.app",
    "appspot.com",
    "googleusercontent.com",
    "run.app",
    "cloudfunctions.net",
    "myshopify.com",
    "shopify.com",
    "zendesk.com",
    "freshdesk.com",
    "atlassian.net",
    "jira.com",
    "salesforce.com",
    "force.com",
    "site.com",
    "wpengine.com",
    "wordpress.com",
    "webflow.io",
    "ghost.io",
    "surge.sh",
    "fly.dev",
    "onrender.com",
    "railway.app",
    "ngrok.io",
    "npmjs.com",
    "github.com",
    "facebook.com",
    "play.google.com",
    "apps.apple.com",
    "chrome.google.com",
    "chromewebstore.google.com",
)

# Skip saturated tier-1 mega-corporations and strict Zero-Trust defense targets.
OVERSATURATED_HANDLES = {
    "adobe",
    "airbnb",
    "alibaba",
    "amazon",
    "amazonwebservices",
    "anduril_industries",
    "apple",
    "att",
    "binance",
    "blend-labs",  # HackerOne program forbids automated scanning
    "bookingcom",
    "bytedance",
    "cisco",
    "cloudflare",
    "coinbase",
    "dell",
    "deptofdefense",
    "discord",
    "dropbox",
    "ebay",
    "epicgames",
    "facebook",
    "fastly",
    "GeneralMotors",
    "github",
    "gitlab",
    "goldmansachs",
    "google",
    "grab",
    "hilton",
    "ibm",
    "indeed",
    "intel",
    "kong",
    "linkedin",
    "marriott",
    "mercadolibre",
    "meta",
    "microsoft",
    "netflix",
    "nintendo",
    "nvidia",
    "openai",
    "oracle",
    "paypal",
    "pinterest",
    "playstation",
    "reddit",
    "riot",
    "robinhood",
    "robinhood_markets",
    "salesforce",
    "samsung",
    "shopify",
    "slack",
    "snapchat",
    "sony",
    "spotify",
    "starbucks",
    "stripchat",
    "stripe",
    "t-mobile",
    "tesla",
    "tiktok",
    "trip_com",
    "twitch",
    "twitter",
    "uber",
    "valve",
    "verily_life_sciences",
    "verizon",
    "visa",
    "walmart",
    "wellsfargo",
    "wellsfargo-bbp",
    "wordpress",
    "x",
    "yahoo",
    "zoom",
}

SLUG_CLEAN_RE = re.compile(r"[^a-z0-9_-]+")
HOST_TOKEN_RE = re.compile(r"(\*\.[a-z0-9][a-z0-9.-]+\.[a-z]{2,63}|[a-z0-9][a-z0-9.-]+\.[a-z]{2,63})", re.IGNORECASE)
GH_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
GH_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
GH_RESERVED_OWNERS = {
    "apps",
    "collections",
    "enterprise",
    "explore",
    "features",
    "issues",
    "login",
    "marketplace",
    "notifications",
    "pricing",
    "pulls",
    "search",
    "security",
    "settings",
    "sponsors",
    "topics",
    "trending",
    "users",
}
GH_RESERVED_REPOS = {
    "issues",
    "packages",
    "people",
    "projects",
    "pulls",
    "repositories",
    "security",
    "settings",
    "teams",
}
NEW_SCOPES_TTL_SECONDS = 48 * 3600


def _read_scope_entries(path: Path) -> set[str]:
    """Read non-exclusion asset lines from an existing target scope file."""
    entries: set[str] = set()
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        ln = line.strip()
        if not ln or ln.startswith("#") or ln.startswith("!"):
            continue
        entries.add(ln)
    return entries


def _update_new_scopes_manifest(
    targets_dir: Path,
    newly_added: dict[str, list[str]],
    now_ts: float | None = None,
) -> dict:
    """Persist a 48h TTL manifest of newly added programs or wildcard/exact assets."""
    now = float(now_ts if now_ts is not None else time.time())
    manifest_path = targets_dir / "_new_scopes.json"
    programs: dict[str, dict] = {}
    if manifest_path.exists():
        try:
            loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("programs"), dict):
                for slug, entry in loaded["programs"].items():
                    if not isinstance(entry, dict):
                        continue
                    added_at = float(entry.get("added_at") or 0)
                    if (now - added_at) <= NEW_SCOPES_TTL_SECONDS and entry.get("assets"):
                        programs[slug] = entry
        except Exception:
            programs = {}

    day = datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d")
    for slug, assets in newly_added.items():
        clean_assets = sorted({str(a).strip() for a in assets if str(a).strip()})
        if not clean_assets:
            continue
        prev_assets = list((programs.get(slug) or {}).get("assets") or [])
        merged = sorted(set(prev_assets) | set(clean_assets))[:25]
        programs[slug] = {
            "added_at": int(now),
            "date": day,
            "assets": merged,
        }

    manifest = {"updated_at": int(now), "programs": programs}
    if programs or manifest_path.exists():
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8")
    return manifest


def _slugify(raw: str) -> str:
    slug = SLUG_CLEAN_RE.sub("_", raw.lower().strip()).strip("_-")
    return slug[:42]


def _is_shared_suffix(domain: str) -> bool:
    base = domain[2:] if domain.startswith("*.") else domain
    return any(base == sfx or base.endswith("." + sfx) for sfx in SHARED_HOSTING_SUFFIXES)


def _extract_clean_host(raw: str, allow_wildcard: bool = True, reject_subpath: bool = False) -> str | None:
    """Extract a clean domain or `*.domain` wildcard, rejecting placeholders and optionally sub-path URLs."""
    if not raw or any(ch in raw for ch in ("<", ">", "{", "}", " ", "*.") if ch in ("<", ">", "{", "}")):
        return None
    s = raw.strip().lower()
    s = s.split("(", 1)[0].split(",", 1)[0].strip()
    if "://" in s:
        parsed = urlparse(s)
        host = parsed.netloc
        path = parsed.path.strip("/")
        # If an out-of-scope URL specifies a sub-path (e.g. domain.com/blog), do not exclude the whole host.
        if path and reject_subpath:
            return None
    else:
        parts = s.split("/", 1)
        host = parts[0]
        if len(parts) > 1 and parts[1].strip() and reject_subpath:
            return None

    host = host.split("@")[-1].split(":")[0].strip(".")
    if host.startswith("http"):
        return None
    if allow_wildcard and WILDCARD_RE.match(host):
        return None if _is_shared_suffix(host) else host
    if DOMAIN_RE.match(host):
        return None if _is_shared_suffix(host) else host
    return None


def _parse_github_asset(raw: str) -> tuple[str | None, str | None]:
    """Parse a GitHub URL or identifier into (owner/repo, None) or (None, org)."""
    s = (raw or "").strip()
    if not s or "github.com" not in s.lower():
        return None, None
    s = s.split("(", 1)[0].split(",", 1)[0].strip()
    if s.lower().startswith("git@github.com:"):
        path = s.split(":", 1)[1]
    else:
        url = s if "://" in s else f"https://{s}"
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower().strip(".")
        if host not in ("github.com", "www.github.com"):
            return None, None
        path = parsed.path or ""

    segs = [seg.strip() for seg in path.strip("/").split("/") if seg.strip()]
    if not segs:
        return None, None

    if segs[0].lower() == "orgs":
        if len(segs) < 2:
            return None, None
        owner = segs[1]
        if not GH_OWNER_RE.match(owner) or owner.lower() in GH_RESERVED_OWNERS:
            return None, None
        return None, owner

    owner = segs[0]
    if not GH_OWNER_RE.match(owner) or owner.lower() in GH_RESERVED_OWNERS:
        return None, None

    if len(segs) == 1 or segs[1] in ("*", "repositories"):
        return None, owner

    repo = segs[1]
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    if "*" in repo or not GH_REPO_RE.match(repo) or repo.lower() in GH_RESERVED_REPOS:
        return None, None
    return f"{owner}/{repo}", None


def _extract_hackerone_source_repos(data: list[dict], now_ts: float | None = None) -> dict:
    """Extract paid, eligible, non-oversaturated HackerOne open-source GitHub repositories and orgs."""
    sev_rank = {"critical": 0, "high": 1, "medium": 2}
    repos_by_key: dict[str, dict] = {}
    orgs_by_key: dict[str, dict] = {}

    for p in data:
        if p.get("submission_state") != "open" or not p.get("offers_bounties"):
            continue
        handle = _slugify(p.get("handle") or p.get("name") or "")
        if not handle or handle in OVERSATURATED_HANDLES:
            continue
        prog_url = str(p.get("url") or f"https://hackerone.com/{handle}")
        targets = p.get("targets") or {}

        excluded_repos: set[str] = set()
        excluded_orgs: set[str] = set()
        for item in targets.get("out_of_scope") or []:
            ident = str(item.get("asset_identifier") or "")
            ex_repo, ex_org = _parse_github_asset(ident)
            if ex_repo:
                excluded_repos.add(ex_repo.lower())
            if ex_org:
                excluded_orgs.add(ex_org.lower())
        for item in targets.get("in_scope") or []:
            if not item.get("eligible_for_submission", True):
                ident = str(item.get("asset_identifier") or "")
                ex_repo, ex_org = _parse_github_asset(ident)
                if ex_repo:
                    excluded_repos.add(ex_repo.lower())
                if ex_org:
                    excluded_orgs.add(ex_org.lower())

        for item in targets.get("in_scope") or []:
            ident = str(item.get("asset_identifier") or "").strip()
            atype = str(item.get("asset_type") or "").upper()
            if not item.get("eligible_for_submission", True):
                continue
            if not item.get("eligible_for_bounty"):
                continue
            sev = str(item.get("max_severity") or "").lower()
            if sev not in sev_rank:
                continue
            if atype not in ("SOURCE_CODE", "URL", "OTHER"):
                continue
            repo_name, org_name = _parse_github_asset(ident)
            if repo_name:
                rk = repo_name.lower()
                if rk in excluded_repos or rk.split("/", 1)[0] in excluded_orgs:
                    continue
                prev = repos_by_key.get(rk)
                if prev is None or sev_rank[sev] < sev_rank[prev["max_severity"]]:
                    repos_by_key[rk] = {
                        "program": handle,
                        "repo": repo_name,
                        "max_severity": sev,
                        "program_url": prog_url,
                    }
            elif org_name:
                ok = org_name.lower()
                if ok in excluded_orgs:
                    continue
                prev = orgs_by_key.get(ok)
                if prev is None or sev_rank[sev] < sev_rank[prev["max_severity"]]:
                    orgs_by_key[ok] = {
                        "program": handle,
                        "org": org_name,
                        "max_severity": sev,
                        "program_url": prog_url,
                    }

    repos = sorted(
        repos_by_key.values(),
        key=lambda x: (sev_rank[x["max_severity"]], x["program"], x["repo"].lower()),
    )
    orgs = sorted(
        orgs_by_key.values(),
        key=lambda x: (sev_rank[x["max_severity"]], x["program"], x["org"].lower()),
    )
    return {
        "updated_at": int(now_ts if now_ts is not None else time.time()),
        "repos": repos,
        "orgs": orgs,
    }


def _parse_hackerone(data: list[dict]) -> list[dict]:
    programs = []
    for p in data:
        if p.get("submission_state") != "open" or not p.get("offers_bounties"):
            continue
        handle = _slugify(p.get("handle") or p.get("name") or "")
        if not handle or handle in OVERSATURATED_HANDLES:
            continue
        targets = p.get("targets") or {}
        wildcards = set()
        domains = set()
        excludes = set()

        for item in targets.get("in_scope") or []:
            ident = str(item.get("asset_identifier") or "")
            atype = str(item.get("asset_type") or "").upper()
            if not item.get("eligible_for_submission", True):
                ex = _extract_clean_host(ident, allow_wildcard=True, reject_subpath=True)
                if ex:
                    excludes.add(ex)
                continue
            if not item.get("eligible_for_bounty"):
                continue
            sev = str(item.get("max_severity") or "").lower()
            if sev not in ("critical", "high", "medium"):
                continue
            instr = str(item.get("instruction") or "").lower()
            if "vpn required" in instr or "only accessible via vpn" in instr:
                continue
            if atype == "WILDCARD" or ident.startswith("*."):
                clean = _extract_clean_host(ident, allow_wildcard=True)
                if clean and clean.startswith("*."):
                    wildcards.add(clean)
            elif atype in ("URL", "DOMAIN", "API"):
                clean = _extract_clean_host(ident, allow_wildcard=False)
                if clean and not clean.startswith("*."):
                    domains.add(clean)
            elif atype == "OTHER" and ("." in ident) and (" " not in ident) and (ident.startswith("http") or ident.startswith("*.")):
                clean = _extract_clean_host(ident, allow_wildcard=True)
                if clean:
                    if clean.startswith("*."):
                        wildcards.add(clean)
                    else:
                        domains.add(clean)

        for item in targets.get("out_of_scope") or []:
            ident = str(item.get("asset_identifier") or "")
            if "://" in ident:
                ex = _extract_clean_host(ident, allow_wildcard=True, reject_subpath=True)
                if ex:
                    excludes.add(ex)
                continue
            for tok in HOST_TOKEN_RE.findall(ident):
                ex = _extract_clean_host(tok, allow_wildcard=True, reject_subpath=True)
                if ex:
                    excludes.add(ex)

        wc_roots = [w[2:] for w in wildcards]
        extra_domains = sorted(
            d for d in domains if not any(d == wr or d.endswith("." + wr) for wr in wc_roots)
        )
        capped_wildcards = sorted(wildcards)[:25]
        if capped_wildcards or extra_domains:
            eff = int(p.get("response_efficiency_percentage") or 80)
            selected_exact = extra_domains[: max(0, 60 - len(capped_wildcards))]
            combined_targets = capped_wildcards + [f"={d}" for d in selected_exact]
            programs.append(
                {
                    "slug": handle,
                    "platform": "hackerone",
                    "url": p.get("url", ""),
                    "wildcards": combined_targets,
                    "excludes": sorted(excludes - set(capped_wildcards) - set(extra_domains)),
                    "score": (
                        eff
                        + (15 if p.get("allows_bounty_splitting") else 0)
                        + (30 if capped_wildcards else 0)
                        + len(capped_wildcards) * 4
                        + min(len(extra_domains), 15)
                    ),
                }
            )
    return programs


def _parse_bugcrowd(data: list[dict]) -> list[dict]:
    programs = []
    for p in data:
        max_pay = p.get("max_payout") or 0
        if not isinstance(max_pay, (int, float)) or max_pay < 500:
            continue
        url = str(p.get("url") or "")
        raw_slug = url.rstrip("/").rsplit("/", 1)[-1] or str(p.get("name") or "")
        slug = _slugify(raw_slug)
        if not slug or slug in OVERSATURATED_HANDLES:
            continue

        targets = p.get("targets") or {}
        wildcards = set()
        excludes = set()

        for item in targets.get("in_scope") or []:
            for field in ("target", "uri", "name"):
                val = str(item.get(field) or "").strip()
                if val.startswith("*.") or "://*." in val:
                    clean = _extract_clean_host(val, allow_wildcard=True)
                    if clean and clean.startswith("*."):
                        wildcards.add(clean)

        for item in targets.get("out_of_scope") or []:
            for field in ("target", "uri", "name"):
                val = str(item.get(field) or "").strip()
                ex = _extract_clean_host(val, allow_wildcard=True)
                if ex:
                    excludes.add(ex)

        if 1 <= len(wildcards) <= 25:
            safe = 20 if str(p.get("safe_harbor") or "").lower() == "full" else 5
            pay_bonus = min(int(max_pay // 500), 25)
            programs.append(
                {
                    "slug": f"bc_{slug}" if len(slug) < 4 else slug,
                    "platform": "bugcrowd",
                    "url": url,
                    "wildcards": sorted(wildcards),
                    "excludes": sorted(excludes - wildcards),
                    "score": 70 + safe + pay_bonus + len(wildcards) * 3,
                }
            )
    return programs


def _parse_yeswehack(data: list[dict]) -> list[dict]:
    programs = []
    for p in data:
        if not p.get("public") or p.get("disabled"):
            continue
        max_pay = p.get("max_bounty") or 0
        if not isinstance(max_pay, (int, float)) or max_pay < 500:
            continue
        raw_id = str(p.get("id") or p.get("name") or "")
        slug = _slugify(raw_id.replace("-bug-bounty-program", "").replace("-public", ""))
        if not slug or slug in OVERSATURATED_HANDLES:
            continue

        targets = p.get("targets") or {}
        wildcards = set()
        excludes = set()

        for item in targets.get("in_scope") or []:
            val = str(item.get("target") or "").strip()
            if val.startswith("*.") or "://*." in val:
                clean = _extract_clean_host(val, allow_wildcard=True)
                if clean and clean.startswith("*."):
                    wildcards.add(clean)

        for item in targets.get("out_of_scope") or []:
            val = str(item.get("target") or "").strip()
            ex = _extract_clean_host(val, allow_wildcard=True)
            if ex:
                excludes.add(ex)

        if 1 <= len(wildcards) <= 25:
            programs.append(
                {
                    "slug": slug,
                    "platform": "yeswehack",
                    "url": f"https://yeswehack.com/programs/{p.get('id', '')}",
                    "wildcards": sorted(wildcards),
                    "excludes": sorted(excludes - wildcards),
                    "score": 80 + min(int(max_pay // 500), 20) + len(wildcards) * 3,
                }
            )
    return programs


def _parse_intigriti(data: list[dict]) -> list[dict]:
    programs = []
    for p in data:
        if p.get("status") != "open" or p.get("confidentiality_level") != "public":
            continue
        if p.get("tacRequired") or p.get("twoFactorRequired"):
            continue
        max_b = (p.get("max_bounty") or {}).get("value") or 0
        if not isinstance(max_b, (int, float)) or max_b < 500:
            continue
        slug = _slugify(str(p.get("company_handle") or p.get("handle") or ""))
        if not slug or slug in OVERSATURATED_HANDLES:
            continue

        targets = p.get("targets") or {}
        wildcards = set()
        excludes = set()
        for item in targets.get("in_scope") or []:
            if str(item.get("impact") or "").lower() == "no bounty":
                continue
            val = str(item.get("endpoint") or "").strip()
            if val.startswith("*."):
                clean = _extract_clean_host(val, allow_wildcard=True)
                if clean and clean.startswith("*."):
                    wildcards.add(clean)

        for item in targets.get("out_of_scope") or []:
            val = str(item.get("endpoint") or "").strip()
            ex = _extract_clean_host(val, allow_wildcard=True)
            if ex:
                excludes.add(ex)

        if 1 <= len(wildcards) <= 25:
            programs.append(
                {
                    "slug": slug,
                    "platform": "intigriti",
                    "url": str(p.get("url") or ""),
                    "wildcards": sorted(wildcards),
                    "excludes": sorted(excludes - wildcards),
                    "score": 78 + min(int(max_b // 500), 20),
                }
            )
    return programs


def sync_paid_scopes(
    targets_dir: Path,
    limit: int = 240,
    include_intigriti: bool = False,
    preserve_focus: list[str] | None = None,
    platforms: tuple[str, ...] = ("hackerone",),
) -> list[str]:
    """Fetch public paid bounty programs for selected platforms, write targets/<slug>.txt, and update _focus.txt."""
    targets_dir.mkdir(parents=True, exist_ok=True)
    candidates: list[dict] = []

    allowed_platforms = {pl.strip().lower() for pl in (platforms or ("hackerone",)) if pl.strip()}
    if include_intigriti:
        allowed_platforms.add("intigriti")

    all_parsers = [
        ("hackerone", _parse_hackerone),
        ("bugcrowd", _parse_bugcrowd),
        ("yeswehack", _parse_yeswehack),
        ("intigriti", _parse_intigriti),
    ]
    parsers = [(name, fn) for name, fn in all_parsers if name in allowed_platforms]

    for name, fn in parsers:
        try:
            resp = requests.get(FEEDS[name], timeout=35)
            if resp.status_code == 200:
                payload = resp.json()
                parsed = fn(payload)
                print(f"[+] {name}: {len(parsed)} paid mid-tier wildcard programs matched")
                candidates.extend(parsed)
                if name == "hackerone" and isinstance(payload, list):
                    src_manifest = _extract_hackerone_source_repos(payload)
                    (targets_dir / "_source_repos.json").write_text(
                        json.dumps(src_manifest, ensure_ascii=False, indent=1),
                        encoding="utf-8",
                    )
                    print(
                        f"[+] hackerone SOURCE_CODE: {len(src_manifest['repos'])} repos, "
                        f"{len(src_manifest['orgs'])} orgs saved to targets/_source_repos.json"
                    )
        except Exception as e:
            print(f"[!] {name} feed failed: {type(e).__name__}")

    # Deduplicate by root wildcard set and slug, keeping highest score.
    candidates.sort(key=lambda x: x["score"], reverse=True)
    seen_slugs: set[str] = set()
    seen_roots: set[str] = set()
    selected: list[dict] = []

    for c in candidates:
        slug = c["slug"]
        if slug in seen_slugs or slug in OVERSATURATED_HANDLES:
            continue
        roots_sig = ",".join(c["wildcards"])
        if roots_sig in seen_roots:
            continue
        seen_slugs.add(slug)
        seen_roots.add(roots_sig)
        selected.append(c)
        if len(selected) >= limit:
            break

    if not selected:
        print("[!] No upstream entries matched; keeping existing _focus.txt")
        focus_path = targets_dir / "_focus.txt"
        if focus_path.exists():
            return [
                ln.strip()
                for ln in focus_path.read_text(encoding="utf-8", errors="ignore").splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
        return []

    had_existing_targets = any(
        p.stem != "test_target" and not p.stem.startswith("_") for p in targets_dir.glob("*.txt")
    )
    newly_added: dict[str, list[str]] = {}
    written_slugs: list[str] = []
    for c in selected:
        slug = c["slug"]
        target_path = targets_dir / f"{slug}.txt"
        prev_entries = _read_scope_entries(target_path) if target_path.exists() else set()
        if had_existing_targets:
            added_assets = sorted(set(c["wildcards"]) - prev_entries)
            if added_assets:
                newly_added[slug] = added_assets
        lines = [
            f"# Auto-synced paid bounty scope ({c['platform']}): {c['url']}",
            *c["wildcards"],
            *[f"!{ex}" for ex in c["excludes"]],
        ]
        target_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        audit_target_file(target_path)
        written_slugs.append(slug)

    _update_new_scopes_manifest(targets_dir, newly_added)

    focus_list: list[str] = []
    for p in preserve_focus or []:
        tfile = targets_dir / f"{p}.txt"
        if p in OVERSATURATED_HANDLES or not tfile.exists() or p in focus_list:
            continue
        if allowed_platforms == {"hackerone"}:
            hdr = (tfile.read_text(encoding="utf-8", errors="ignore").splitlines() or [""])[0].lower()
            if "hackerone" not in hdr:
                continue
        focus_list.append(p)
    for slug in written_slugs:
        if slug not in focus_list:
            focus_list.append(slug)

    focus_lines = [
        "# Active Paid HackerOne Bug Bounty Focus List (NOVA v5.2)",
        "# Filtered strictly for HackerOne offers_bounties=true scopes and official !exclude rules.",
        "",
        *focus_list[:limit],
    ]
    (targets_dir / "_focus.txt").write_text("\n".join(focus_lines) + "\n", encoding="utf-8")
    return focus_list[:limit]


def main() -> None:
    ap = argparse.ArgumentParser(description="Sync paid HackerOne bug bounty scopes into targets/")
    ap.add_argument("--limit", type=int, default=240, help="Target count for _focus.txt (default: 240)")
    ap.add_argument("--platforms", default="hackerone", help="Comma-separated platforms (default: hackerone)")
    ap.add_argument("--include-intigriti", action="store_true", help="Include public Intigriti programs without TAC")
    args = ap.parse_args()

    root = Path(__file__).resolve().parent.parent
    keep = [
        "bybit_fintech",
        "unico_idtech",
        "remitly",
        "toolsforhumanity",
        "crypto",
        "varonis",
        "dynatrace",
        "khealth",
        "boozt",
        "bykea",
        "dyson",
        "banco_plata",
        "hypr-corp",
        "superhuman",
    ]
    active = sync_paid_scopes(
        root / "targets",
        limit=args.limit,
        include_intigriti=args.include_intigriti,
        preserve_focus=keep,
        platforms=tuple(p.strip().lower() for p in args.platforms.split(",") if p.strip()),
    )
    print(f"[=] Synced {len(active)} active paid wildcard programs into targets/_focus.txt")


if __name__ == "__main__":
    main()
