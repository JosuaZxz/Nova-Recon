"""Strictly read-only vendor identity verification for discovered credentials."""

from __future__ import annotations

import base64
import json
import re

try:
    import requests
except ImportError:
    requests = None


def verify_credential_status(
    secret_name: str, raw_value: str, timeout: float = 6.0
) -> tuple[str, str]:
    """
    Verify whether a candidate credential is active or revoked using strictly
    read-only status/identity endpoints.

    Returns ("active" | "revoked" | "unverified", safe_summary).
    Never includes raw_value in the returned summary.
    """
    val = (raw_value or "").strip()
    if not val or requests is None:
        return "unverified", ""

    name_l = (secret_name or "").lower()
    try:
        # GitHub PAT
        if val.startswith(("ghp_", "github_pat_")) or "github" in name_l:
            r = requests.get(
                "https://api.github.com/user",
                headers={
                    "Authorization": f"Bearer {val}",
                    "Accept": "application/vnd.github+json",
                },
                timeout=timeout,
            )
            if r.status_code == 200:
                scopes = r.headers.get("X-OAuth-Scopes", "") or "fine-grained/default"
                login = str((r.json() or {}).get("login") or "authenticated")[:40]
                return "active", f"GitHub GET /user 200 (login={login}, scopes={scopes[:80]})"
            if r.status_code == 401:
                return "revoked", "GitHub HTTP 401 Unauthorized"
            return "unverified", ""

        # Slack Token
        if val.startswith(("xoxb-", "xoxp-")) or "slack" in name_l:
            r = requests.post(
                "https://slack.com/api/auth.test",
                headers={"Authorization": f"Bearer {val}"},
                timeout=timeout,
            )
            if r.status_code == 200:
                data = r.json() if r.content else {}
                if data.get("ok") is True:
                    team = str(data.get("team") or "workspace")[:40]
                    return "active", f"Slack auth.test ok=true (team={team})"
                return "revoked", f"Slack auth.test error={data.get('error', 'invalid_auth')}"
            return "unverified", ""

        # Stripe Live / Restricted Secret Key
        if val.startswith(("sk_live_", "rk_live_")) or "stripe" in name_l:
            r = requests.get(
                "https://api.stripe.com/v1/account",
                auth=(val, ""),
                timeout=timeout,
            )
            if r.status_code == 200:
                acct = str((r.json() or {}).get("id") or "acct")[:32]
                return "active", f"Stripe GET /v1/account 200 (id={acct})"
            if r.status_code == 401:
                return "revoked", "Stripe HTTP 401 Unauthorized"
            return "unverified", ""

        # SendGrid API Key
        if val.startswith("SG.") or "sendgrid" in name_l:
            r = requests.get(
                "https://api.sendgrid.com/v3/user/profile",
                headers={"Authorization": f"Bearer {val}"},
                timeout=timeout,
            )
            if r.status_code == 200:
                return "active", "SendGrid GET /v3/user/profile 200 OK"
            if r.status_code in (401, 403):
                return "revoked", f"SendGrid HTTP {r.status_code}"
            return "unverified", ""

        # OpenAI API Key
        if val.startswith("sk-proj-") or ("openai" in name_l and val.startswith("sk-")):
            r = requests.get(
                "https://api.openai.com/v1/models",
                headers={"Authorization": f"Bearer {val}"},
                timeout=timeout,
            )
            if r.status_code == 200:
                return "active", "OpenAI GET /v1/models 200 OK"
            if r.status_code == 401:
                return "revoked", "OpenAI HTTP 401 Unauthorized"
            return "unverified", ""

        # HuggingFace Access Token
        if val.startswith("hf_") or "huggingface" in name_l:
            r = requests.get(
                "https://huggingface.co/api/whoami-v2",
                headers={"Authorization": f"Bearer {val}"},
                timeout=timeout,
            )
            if r.status_code == 200:
                uname = str((r.json() or {}).get("name") or "user")[:40]
                return "active", f"HuggingFace whoami-v2 200 (user={uname})"
            if r.status_code == 401:
                return "revoked", "HuggingFace HTTP 401 Unauthorized"
            return "unverified", ""

        # Mapbox Secret Token
        if val.startswith("sk.eyJ") or ("mapbox" in name_l and val.startswith("sk.")):
            r = requests.get(
                "https://api.mapbox.com/tokens/v2",
                params={"access_token": val},
                timeout=timeout,
            )
            if r.status_code == 200:
                code = str((r.json() or {}).get("code") or "")
                if code == "TokenValid":
                    return "active", "Mapbox tokens/v2 TokenValid"
                return "revoked", f"Mapbox token status={code or 'invalid'}"
            if r.status_code in (401, 403):
                return "revoked", f"Mapbox HTTP {r.status_code}"
            return "unverified", ""

        # Vercel Access Token
        if val.startswith("vcp_") or ("vercel" in name_l and val.startswith("vcp_")):
            r = requests.get(
                "https://api.vercel.com/v2/user",
                headers={"Authorization": f"Bearer {val}"},
                timeout=timeout,
            )
            if r.status_code == 200:
                uname = str(((r.json() or {}).get("user") or {}).get("username") or "user")[:40]
                return "active", f"Vercel GET /v2/user 200 (username={uname})"
            if r.status_code in (401, 403):
                return "revoked", f"Vercel HTTP {r.status_code}"
            return "unverified", ""

        # DigitalOcean PAT
        if val.startswith("dop_v1_") or "digitalocean" in name_l:
            r = requests.get(
                "https://api.digitalocean.com/v2/account",
                headers={"Authorization": f"Bearer {val}"},
                timeout=timeout,
            )
            if r.status_code == 200:
                status_val = str(((r.json() or {}).get("account") or {}).get("status") or "active")[:32]
                return "active", f"DigitalOcean GET /v2/account 200 (status={status_val})"
            if r.status_code == 401:
                return "revoked", "DigitalOcean HTTP 401 Unauthorized"
            return "unverified", ""

        # Postman API Key
        if val.startswith("PMAK-") or "postman" in name_l:
            r = requests.get(
                "https://api.getpostman.com/me",
                headers={"X-Api-Key": val},
                timeout=timeout,
            )
            if r.status_code == 200:
                uname = str(((r.json() or {}).get("user") or {}).get("username") or "user")[:40]
                return "active", f"Postman GET /me 200 (user={uname})"
            if r.status_code in (401, 403):
                return "revoked", f"Postman HTTP {r.status_code}"
            return "unverified", ""

        # HubSpot Private App Token
        if val.startswith(("pat-na1-", "pat-eu1-")) or "hubspot" in name_l:
            r = requests.get(
                "https://api.hubapi.com/account-info/v3/details",
                headers={"Authorization": f"Bearer {val}"},
                timeout=timeout,
            )
            if r.status_code == 200:
                portal = str((r.json() or {}).get("portalId") or "portal")[:32]
                return "active", f"HubSpot GET /account-info/v3/details 200 (portalId={portal})"
            if r.status_code == 401:
                return "revoked", "HubSpot HTTP 401 Unauthorized"
            return "unverified", ""

        # Notion Integration Token
        if val.startswith("ntn_") or "notion" in name_l:
            r = requests.get(
                "https://api.notion.com/v1/users/me",
                headers={"Authorization": f"Bearer {val}", "Notion-Version": "2022-06-28"},
                timeout=timeout,
            )
            if r.status_code == 200:
                bot_name = str((r.json() or {}).get("name") or "integration")[:40]
                return "active", f"Notion GET /v1/users/me 200 (name={bot_name})"
            if r.status_code == 401:
                return "revoked", "Notion HTTP 401 Unauthorized"
            return "unverified", ""

        # Figma Personal Access Token
        if val.startswith("figd_") or "figma" in name_l:
            r = requests.get(
                "https://api.figma.com/v1/me",
                headers={"X-Figma-Token": val},
                timeout=timeout,
            )
            if r.status_code == 200:
                handle = str((r.json() or {}).get("handle") or "user")[:40]
                return "active", f"Figma GET /v1/me 200 (handle={handle})"
            if r.status_code in (401, 403):
                return "revoked", f"Figma HTTP {r.status_code}"
            return "unverified", ""

        # Airtable PAT
        if (val.startswith("pat") and "." in val and len(val) > 70) or "airtable" in name_l:
            r = requests.get(
                "https://api.airtable.com/v0/meta/whoami",
                headers={"Authorization": f"Bearer {val}"},
                timeout=timeout,
            )
            if r.status_code == 200:
                uid = str((r.json() or {}).get("id") or "user")[:32]
                return "active", f"Airtable GET /v0/meta/whoami 200 (id={uid})"
            if r.status_code == 401:
                return "revoked", "Airtable HTTP 401 Unauthorized"
            return "unverified", ""

        # OpenRouter API Key
        if val.startswith("sk-or-v1-") or "openrouter" in name_l:
            r = requests.get(
                "https://openrouter.ai/api/v1/auth/key",
                headers={"Authorization": f"Bearer {val}"},
                timeout=timeout,
            )
            if r.status_code == 200:
                label = str(((r.json() or {}).get("data") or {}).get("label") or "key")[:40]
                return "active", f"OpenRouter GET /api/v1/auth/key 200 (label={label})"
            if r.status_code in (401, 403):
                return "revoked", f"OpenRouter HTTP {r.status_code}"
            return "unverified", ""

        # Supabase Management PAT
        if val.startswith("sbp_") or ("supabase pat" in name_l):
            r = requests.get(
                "https://api.supabase.com/v1/projects",
                headers={"Authorization": f"Bearer {val}"},
                timeout=timeout,
            )
            if r.status_code == 200:
                cnt = len(r.json()) if isinstance(r.json(), list) else 0
                return "active", f"Supabase Management GET /v1/projects 200 (projects={cnt})"
            if r.status_code == 401:
                return "revoked", "Supabase Management HTTP 401 Unauthorized"
            return "unverified", ""

        # Supabase service_role JWT
        if "supabase" in name_l and val.startswith("eyJ") and val.count(".") == 2:
            seg = val.split(".")[1]
            padded = seg + ("=" * (-len(seg) % 4))
            claims = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8", "ignore"))
            ref = str(claims.get("ref") or "").strip().lower()
            if ref and re.fullmatch(r"[a-z0-9]{12,32}", ref):
                r = requests.get(
                    f"https://{ref}.supabase.co/rest/v1/",
                    headers={"apikey": val, "Authorization": f"Bearer {val}"},
                    timeout=timeout,
                )
                if r.status_code == 200:
                    return "active", f"Supabase REST /rest/v1/ 200 (ref={ref}, role=service_role)"
                if r.status_code == 401:
                    return "revoked", f"Supabase HTTP 401 Unauthorized (ref={ref})"
            return "unverified", ""
    except Exception:
        return "unverified", ""

    return "unverified", ""
