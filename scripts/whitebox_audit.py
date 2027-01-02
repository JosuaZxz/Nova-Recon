#!/usr/bin/env python3
"""NOVA v5.2 Defensive Static Commit Reviewer for paid HackerOne open-source repositories."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import time

import requests

from js_intel import SECRET_PATTERNS, redact, scan_js_secrets

GITHUB_API = "https://api.github.com"
ORG_CACHE_TTL_SECONDS = 6 * 3600
INITIAL_LOOKBACK_SECONDS = 7 * 24 * 3600
MAX_PATCH_BYTES = 18_000
MAX_DIFF_EXCERPT = 3_400

SOURCE_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".go",
    ".rb",
    ".php",
    ".java",
    ".kt",
    ".cs",
    ".rs",
    ".sol",
    ".move",
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".hpp",
    ".swift",
    ".scala",
    ".ex",
    ".exs",
    ".sh",
    ".tf",
    ".hcl",
}

SKIP_PATH_SEGMENTS = {
    ".github",
    ".gitlab",
    ".circleci",
    "test",
    "tests",
    "__tests__",
    "__mocks__",
    "__fixtures__",
    "testdata",
    "testing",
    "e2e",
    "integration",
    "playwright",
    "cypress",
    "spec",
    "specs",
    "fixture",
    "fixtures",
    "mock",
    "mocks",
    "example",
    "examples",
    "sample",
    "samples",
    "demo",
    "demos",
    "docs",
    "doc",
    "storybook",
    "scripts",
    "hack",
    "tools",
    "tooling",
    "vendor",
    "node_modules",
    "third_party",
    "dist",
    "build",
    "coverage",
    "benchmarks",
    "bench",
}

SKIP_FILE_SUFFIXES = (
    ".min.js",
    ".d.ts",
    ".test.js",
    ".test.ts",
    ".test.tsx",
    ".spec.js",
    ".spec.ts",
    ".spec.tsx",
    ".mock.js",
    ".mock.ts",
    ".mock.tsx",
    ".stories.js",
    ".stories.ts",
    ".stories.tsx",
    "_test.go",
    "_test.py",
    "_spec.rb",
    "_mock.go",
    "_mock.py",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "cargo.lock",
    "go.sum",
    "poetry.lock",
)

SKIP_FILE_PREFIXES = (
    "test_",
    "mock_",
    "fake_",
    "stub_",
    "taskfile-",
    "gulpfile",
    "gruntfile",
    "webpack.config",
    "vite.config",
    "rollup.config",
    "jest.config",
    "vitest.config",
)

BOT_AUTHOR_MARKERS = (
    "[bot]",
    "dependabot",
    "renovate",
    "github-actions",
    "snyk-bot",
    "pre-commit-ci",
    "mergify",
    "codecov",
)

SECURITY_DIFF_RULES: tuple[tuple[str, int, re.Pattern[str]], ...] = (
    (
        "access-control",
        3,
        re.compile(
            r"\b(authoriz\w*|permission\w*|rbac|acl|is_admin|isAdmin|require_auth|requireAuth|"
            r"authenticate|check_permission|has_permission|tenant_id|tenantId|owner_id|ownerId|"
            r"jwt\.decode|jwt\.verify|verify_token|verifyToken|skip_auth|bypass_auth|allow_all|"
            r"Access-Control-Allow-Origin|AllowCredentials|middleware)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "query-or-command-handling",
        3,
        re.compile(
            r"(\.execute\s*\([^)]*(?:f['\"]|%s|\+\s*[a-zA-Z_]|format\()|"
            r"\b(?:raw_sql|rawQuery|dangerouslySetInnerHTML|innerHTML\s*=|"
            r"subprocess\.\w+\([^)]*shell\s*=\s*True|os\.system\s*\(|child_process\.exec\s*\(|"
            r"eval\s*\(|new\s+Function\s*\())",
            re.IGNORECASE,
        ),
    ),
    (
        "path-archive-or-url-validation",
        2,
        re.compile(
            r"(\bextractall\s*\(|tarfile\.open|zipfile\.ZipFile|filepath\.Join\s*\(|path\.join\s*\(|"
            r"send_file\s*\(|sendFile\s*\(|readFileSync\s*\(|readFile\s*\(|"
            r"redirect\s*\(|open_redirect|return_url|returnUrl|next_url|webhook_url|callback_url|"
            r"requests\.(?:get|post|request)\s*\(|http\.Get\s*\(|fetch\s*\()",
            re.IGNORECASE,
        ),
    ),
    (
        "deserialization-or-signature",
        3,
        re.compile(
            r"(\bpickle\.loads?\s*\(|yaml\.load\s*\(|unserialize\s*\(|ObjectInputStream|"
            r"Marshal\.load|hmac\.compare_digest|timingSafeEqual|verify_signature|verifySignature|"
            r"webhook_secret|signature_valid|ecrecover)",
            re.IGNORECASE,
        ),
    ),
    (
        "smart-contract-safety",
        3,
        re.compile(
            r"\b(delegatecall|selfdestruct|onlyOwner|nonReentrant|transferFrom|safeTransfer|"
            r"mint\s*\(|burn\s*\(|withdraw\s*\(|payable|msg\.sender|tx\.origin|approve\s*\()\b",
            re.IGNORECASE,
        ),
    ),
)

SECURITY_PATH_RE = re.compile(
    r"(auth|login|session|token|jwt|oauth|sso|rbac|acl|perm|role|policy|middleware|"
    r"webhook|upload|download|file|path|archive|proxy|redirect|fetch|http|sql|query|"
    r"crypto|sign|verify|secret|vault|billing|payment|withdraw|contract|bridge)",
    re.IGNORECASE,
)

COMMENT_LINE_RE = re.compile(r"^\s*(?://|#|/\*|\*|--|<!--)")


def _github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "NOVA-Whitebox-Audit/5.2",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _gh_get(path: str, params: dict | None = None, rate_guard: dict | None = None) -> tuple[object | None, int]:
    """Perform a polite read-only GitHub REST API GET call with rate-limit awareness."""
    if rate_guard and rate_guard.get("exhausted"):
        return None, 403
    url = path if path.startswith("http") else f"{GITHUB_API}{path}"
    try:
        resp = requests.get(url, headers=_github_headers(), params=params, timeout=12)
    except Exception:
        return None, 0

    rem_raw = resp.headers.get("X-RateLimit-Remaining")
    if rem_raw is not None and rate_guard is not None:
        try:
            if int(rem_raw) < 15:
                rate_guard["exhausted"] = True
        except ValueError:
            pass

    if resp.status_code in (403, 429):
        if rate_guard is not None and (rem_raw == "0" or "rate limit" in (resp.text or "").lower()):
            rate_guard["exhausted"] = True
        return None, resp.status_code
    if resp.status_code != 200:
        return None, resp.status_code
    try:
        return resp.json(), 200
    except Exception:
        return None, 200


def _parse_iso_ts(raw: str) -> float:
    if not raw:
        return 0.0
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0


def is_reviewable_source_file(filename: str) -> bool:
    """Return True for production source files while excluding tests, docs, vendor, and lockfiles."""
    if not filename:
        return False
    norm = filename.replace("\\", "/").strip("/")
    low = norm.lower()
    if any(low.endswith(sfx) for sfx in SKIP_FILE_SUFFIXES):
        return False
    parts = [p for p in low.split("/") if p]
    if not parts:
        return False
    if any(seg in SKIP_PATH_SEGMENTS for seg in parts[:-1]):
        return False
    base = parts[-1]
    if base.startswith(SKIP_FILE_PREFIXES):
        return False
    ext = Path(base).suffix
    return ext in SOURCE_EXTENSIONS


def _is_bot_or_merge_commit(commit_item: dict) -> bool:
    """Filter out merge commits and automated dependency-update bot commits."""
    parents = commit_item.get("parents") or []
    if len(parents) > 1:
        return True
    commit_obj = commit_item.get("commit") or {}
    msg = str(commit_obj.get("message") or "").strip()
    if msg.lower().startswith(("merge pull request", "merge branch", "merge remote-tracking")):
        return True
    author_login = str(((commit_item.get("author") or {}).get("login")) or "").lower()
    author_name = str(((commit_obj.get("author") or {}).get("name")) or "").lower()
    author_email = str(((commit_obj.get("author") or {}).get("email")) or "").lower()
    combined = f"{author_login} {author_name} {author_email}"
    return any(marker in combined for marker in BOT_AUTHOR_MARKERS)


def extract_diff_changed_lines(patch: str) -> tuple[list[str], list[str]]:
    """Extract added (+) and removed (-) source lines from a unified diff patch."""
    added: list[str] = []
    removed: list[str] = []
    for raw in (patch or "").splitlines():
        if raw.startswith("+++") or raw.startswith("---"):
            continue
        if raw.startswith("+"):
            line = raw[1:]
            if line.strip() and not COMMENT_LINE_RE.match(line):
                added.append(line)
        elif raw.startswith("-"):
            line = raw[1:]
            if line.strip() and not COMMENT_LINE_RE.match(line):
                removed.append(line)
    return added, removed


def score_security_diff(filename: str, patch: str) -> tuple[int, list[str]]:
    """Score a file diff for high-signal defensive security review categories."""
    if not patch or len(patch) > MAX_PATCH_BYTES:
        return 0, []
    added, removed = extract_diff_changed_lines(patch)
    if len(added) + len(removed) < 2:
        return 0, []

    changed_text = "\n".join(added + removed)
    ext = Path(filename).suffix.lower()
    score = 0
    categories: list[str] = []
    for cat, weight, rx in SECURITY_DIFF_RULES:
        if cat == "smart-contract-safety" and ext not in (".sol", ".move"):
            continue
        if rx.search(changed_text):
            score += weight
            categories.append(cat)

    if not categories:
        return 0, []
    if SECURITY_PATH_RE.search(filename):
        score += 2
    # Removing an authorization/permission/signature check is extra high-signal.
    removed_text = "\n".join(removed)
    if removed_text and SECURITY_DIFF_RULES[0][2].search(removed_text):
        score += 2
    return score, categories


def _redact_patch_secrets(patch: str) -> str:
    """Mask any secret token patterns in a patch excerpt before including it in reports."""
    safe = patch
    for _, rx in SECRET_PATTERNS:
        def _mask(match: re.Match[str]) -> str:
            full = match.group(0)
            tok = match.group(1) if match.groups() else full
            if not tok or len(tok) < 8:
                return full
            return full.replace(tok, redact(tok, 4))
        safe = rx.sub(_mask, safe)
    return safe


def inspect_commit_detail(
    repo: str,
    program: str,
    program_url: str,
    max_severity: str,
    detail: dict,
    verify_live_secrets: bool = True,
) -> tuple[list[dict], list[dict]]:
    """
    Analyze a GitHub commit detail payload and return:
    (secret_candidates, scored_code_audit_candidates).
    """
    sha = str(detail.get("sha") or "")
    short_sha = sha[:10]
    commit_url = str(detail.get("html_url") or f"https://github.com/{repo}/commit/{sha}")
    commit_msg = str(((detail.get("commit") or {}).get("message")) or "").splitlines()[0][:200]
    files = detail.get("files") or []

    secret_hits: list[dict] = []
    audit_scored: list[tuple[int, dict]] = []

    for fobj in files[:25]:
        if not isinstance(fobj, dict):
            continue
        filename = str(fobj.get("filename") or "")
        status = str(fobj.get("status") or "").lower()
        patch = str(fobj.get("patch") or "")
        if status == "removed" or not patch or not is_reviewable_source_file(filename):
            continue

        added, _ = extract_diff_changed_lines(patch)
        if added:
            added_text = "\n".join(added)
            raw_secrets = scan_js_secrets(
                added_text,
                f"{commit_url}#file={filename}",
                verify_live=verify_live_secrets,
            )
            for hit in raw_secrets[:2]:
                sev = "critical" if hit.get("confidence") == "verified-live" else "high"
                safe_patch = _redact_patch_secrets(patch[:1600])
                secret_hits.append(
                    {
                        "type": "code-secret",
                        "url": commit_url,
                        "host": repo,
                        "file_path": filename,
                        "severity_hint": sev,
                        "confidence": hit.get("confidence", "strong"),
                        "evidence": f"{hit.get('evidence', 'Hardcoded secret')} in commit {short_sha} ({filename})",
                        "request_evidence": (
                            f"Repository: https://github.com/{repo}\n"
                            f"Commit: {commit_url}\n"
                            f"File: {filename}\n"
                            f"Program: {program_url}"
                        ),
                        "response_evidence": (
                            f"Commit Message: {commit_msg}\n"
                            f"{hit.get('response_evidence', '')}\n\n"
                            f"Diff Excerpt (redacted):\n{safe_patch}"
                        ),
                        "next": (
                            "Konfirmasi commit publik di GitHub, pastikan bukan token dummy/test, "
                            "lalu laporkan ke program HackerOne untuk rotasi kredensial."
                        ),
                    }
                )

        diff_score, cats = score_security_diff(filename, patch)
        if diff_score >= 3 and cats:
            sev_hint = "high" if max_severity == "critical" and diff_score >= 5 else "medium"
            audit_scored.append(
                (
                    diff_score,
                    {
                        "type": "code-audit",
                        "url": commit_url,
                        "host": repo,
                        "file_path": filename,
                        "severity_hint": sev_hint,
                        "confidence": "strong",
                        "evidence": f"Commit {short_sha} changed security-sensitive logic in {filename} ({', '.join(cats)})",
                        "request_evidence": (
                            f"Repository: https://github.com/{repo}\n"
                            f"Commit: {commit_url}\n"
                            f"File: {filename}\n"
                            f"Program: {program_url}"
                        ),
                        "response_evidence": (
                            f"Commit Message: {commit_msg}\n"
                            f"Review Categories: {', '.join(cats)}\n\n"
                            f"Unified Diff:\n{patch[:MAX_DIFF_EXCERPT]}"
                        ),
                        "next": (
                            "Tinjau konteks file penuh pada commit GitHub di atas dan verifikasi "
                            "secara lokal sebelum mengirim laporan ke HackerOne."
                        ),
                    },
                )
            )

    audit_scored.sort(key=lambda item: -item[0])
    return secret_hits, [cand for _, cand in audit_scored[:2]]


def load_whitebox_state(state_dir: Path) -> dict:
    path = state_dir / "_whitebox_state.json"
    if not path.exists():
        return {"repos": {}, "org_cache": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("repos", {})
            data.setdefault("org_cache", {})
            return data
    except Exception:
        pass
    return {"repos": {}, "org_cache": {}}


def save_whitebox_state(state_dir: Path, state: dict) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "_whitebox_state.json").write_text(
        json.dumps(state, ensure_ascii=False, indent=1),
        encoding="utf-8",
    )


def resolve_target_repos(
    manifest: dict,
    state: dict,
    now_ts: float | None = None,
    rate_guard: dict | None = None,
    max_repos_per_org: int = 8,
) -> list[dict]:
    """Combine explicit SOURCE_CODE repos with recently pushed repos from in-scope GitHub orgs."""
    now = float(now_ts if now_ts is not None else time.time())
    org_cache = state.setdefault("org_cache", {})
    by_repo: dict[str, dict] = {}

    for entry in manifest.get("repos") or []:
        repo = str(entry.get("repo") or "").strip()
        if not repo or "/" not in repo:
            continue
        by_repo[repo.lower()] = {
            "program": str(entry.get("program") or "unknown"),
            "repo": repo,
            "max_severity": str(entry.get("max_severity") or "medium").lower(),
            "program_url": str(entry.get("program_url") or ""),
        }

    for entry in manifest.get("orgs") or []:
        org = str(entry.get("org") or "").strip()
        if not org:
            continue
        org_key = org.lower()
        cached = org_cache.get(org_key)
        repo_names: list[str] = []
        if (
            isinstance(cached, dict)
            and (now - float(cached.get("fetched_at") or 0)) < ORG_CACHE_TTL_SECONDS
            and isinstance(cached.get("repos"), list)
        ):
            repo_names = [str(r) for r in cached["repos"] if isinstance(r, str)]
        else:
            data, status = _gh_get(
                f"/orgs/{org}/repos",
                params={"sort": "pushed", "direction": "desc", "per_page": max_repos_per_org + 4, "type": "public"},
                rate_guard=rate_guard,
            )
            if status == 200 and isinstance(data, list):
                for item in data:
                    if not isinstance(item, dict):
                        continue
                    if item.get("fork") or item.get("archived") or item.get("disabled"):
                        continue
                    full_name = str(item.get("full_name") or "").strip()
                    if full_name and "/" in full_name:
                        repo_names.append(full_name)
                    if len(repo_names) >= max_repos_per_org:
                        break
                org_cache[org_key] = {"fetched_at": int(now), "repos": repo_names}
            elif isinstance(cached, dict) and isinstance(cached.get("repos"), list):
                repo_names = [str(r) for r in cached["repos"] if isinstance(r, str)]

        for full_name in repo_names:
            rk = full_name.lower()
            if rk not in by_repo:
                by_repo[rk] = {
                    "program": str(entry.get("program") or "unknown"),
                    "repo": full_name,
                    "max_severity": str(entry.get("max_severity") or "medium").lower(),
                    "program_url": str(entry.get("program_url") or ""),
                }

    repo_state = state.get("repos") or {}
    sev_rank = {"critical": 0, "high": 1, "medium": 2}
    resolved = list(by_repo.values())
    resolved.sort(
        key=lambda r: (
            int((repo_state.get(r["repo"].lower()) or {}).get("last_checked") or 0),
            sev_rank.get(r["max_severity"], 9),
            r["repo"].lower(),
        )
    )
    return resolved


def run_whitebox_audit(
    targets_dir: Path,
    state_dir: Path,
    persist_fn,
    max_repos: int = 60,
    max_commits_per_repo: int = 3,
    max_ai_reviews: int = 30,
    budget_seconds: int = 300,
    now_ts: float | None = None,
    verify_live_secrets: bool = True,
    record_commit_fn=None,
) -> dict:
    """
    Review newly pushed commits across paid HackerOne open-source repos and persist
    AI-validated findings through NOVA's standard deduplicated report pipeline.
    """
    manifest_path = targets_dir / "_source_repos.json"
    if not manifest_path.exists():
        print("[=] targets/_source_repos.json belum ada; jalankan sync-scopes terlebih dahulu.")
        return {"repos_checked": 0, "commits_inspected": 0, "candidates": 0, "saved": 0}

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception:
        print("[!] targets/_source_repos.json rusak; melewati audit white-box.")
        return {"repos_checked": 0, "commits_inspected": 0, "candidates": 0, "saved": 0}

    now = float(now_ts if now_ts is not None else time.time())
    deadline = time.monotonic() + max(15, budget_seconds)
    state = load_whitebox_state(state_dir)
    repo_state = state.setdefault("repos", {})
    rate_guard = {"exhausted": False}

    targets = resolve_target_repos(manifest, state, now_ts=now, rate_guard=rate_guard)
    if not targets:
        save_whitebox_state(state_dir, state)
        print("[=] Tidak ada repo SOURCE_CODE HackerOne berbayar yang aktif.")
        return {"repos_checked": 0, "commits_inspected": 0, "candidates": 0, "saved": 0}

    repos_checked = 0
    commits_inspected = 0
    total_candidates = 0
    total_saved = 0
    ai_reviews_used = 0

    for entry in targets[:max_repos]:
        if time.monotonic() > deadline or rate_guard["exhausted"]:
            break
        repo = entry["repo"]
        rk = repo.lower()
        program = entry["program"]
        prev = repo_state.get(rk) or {}
        prev_sha = str(prev.get("last_sha") or "")

        commits_data, status = _gh_get(
            f"/repos/{repo}/commits",
            params={"per_page": 5},
            rate_guard=rate_guard,
        )
        repos_checked += 1
        if status != 200 or not isinstance(commits_data, list) or not commits_data:
            repo_state[rk] = {"last_sha": prev_sha, "last_checked": int(now)}
            continue

        head_sha = str((commits_data[0] or {}).get("sha") or "")
        if not head_sha:
            repo_state[rk] = {"last_sha": prev_sha, "last_checked": int(now)}
            continue

        if prev_sha and head_sha == prev_sha:
            repo_state[rk] = {"last_sha": prev_sha, "last_checked": int(now)}
            continue

        to_inspect: list[str] = []
        if not prev_sha:
            # First sight: establish baseline and inspect at most 1 recent non-bot commit (<= 7 days).
            for citem in commits_data:
                if not isinstance(citem, dict) or _is_bot_or_merge_commit(citem):
                    continue
                cdate = ((citem.get("commit") or {}).get("committer") or {}).get("date") or ""
                cts = _parse_iso_ts(cdate)
                if cts and (now - cts) <= INITIAL_LOOKBACK_SECONDS:
                    csha = str(citem.get("sha") or "")
                    if csha:
                        to_inspect.append(csha)
                break
        else:
            for citem in commits_data:
                if not isinstance(citem, dict):
                    continue
                csha = str(citem.get("sha") or "")
                if not csha or csha == prev_sha:
                    break
                if _is_bot_or_merge_commit(citem):
                    continue
                to_inspect.append(csha)
                if len(to_inspect) >= max_commits_per_repo:
                    break

        repo_candidates: list[dict] = []
        notable_commits: list[str] = []
        for csha in to_inspect:
            if time.monotonic() > deadline or rate_guard["exhausted"]:
                break
            detail, d_status = _gh_get(f"/repos/{repo}/commits/{csha}", rate_guard=rate_guard)
            if d_status != 200 or not isinstance(detail, dict):
                continue
            commits_inspected += 1
            sec_hits, audit_hits = inspect_commit_detail(
                repo=repo,
                program=program,
                program_url=entry["program_url"],
                max_severity=entry["max_severity"],
                detail=detail,
                verify_live_secrets=verify_live_secrets,
            )
            repo_candidates.extend(sec_hits)
            for ah in audit_hits:
                fp = ah.get("file_path") or ""
                notable_commits.append(f"{repo}@{csha[:8]} ({fp})")
            if audit_hits and ai_reviews_used < max_ai_reviews:
                remaining_slots = max_ai_reviews - ai_reviews_used
                chosen = audit_hits[:remaining_slots]
                repo_candidates.extend(chosen)
                ai_reviews_used += len(chosen)

        repo_state[rk] = {"last_sha": head_sha, "last_checked": int(now)}
        if notable_commits and record_commit_fn is not None:
            try:
                record_commit_fn(program, notable_commits[:5])
            except Exception:
                pass
        if repo_candidates:
            total_candidates += len(repo_candidates)
            saved = persist_fn(program, repo_candidates)
            total_saved += saved

    save_whitebox_state(state_dir, state)
    print(
        f"[+] White-Box Commit Auditor: repos={repos_checked}/{len(targets)} | "
        f"commits={commits_inspected} | candidates={total_candidates} | validated={total_saved}"
        + (" [rate-limit-paused]" if rate_guard["exhausted"] else "")
    )
    return {
        "repos_checked": repos_checked,
        "commits_inspected": commits_inspected,
        "candidates": total_candidates,
        "saved": total_saved,
    }
