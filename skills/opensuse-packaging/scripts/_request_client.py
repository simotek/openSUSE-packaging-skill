#!/usr/bin/env python3
"""Shared client, authentication, and URL-formatting module for request
and review queries across OBS, IBS, and Gitea instances.

Targets supported:
- build.opensuse.org (OBS API https://api.opensuse.org)
- src.opensuse.org   (Gitea forge https://src.opensuse.org)
- build.suse.de      (IBS API https://api.suse.de)
- src.suse.de        (IBS Gitea forge https://src.suse.de)
"""

import json
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

try:
    import _sanitize
except ImportError:
    _sanitize = None

OBS_API = "https://api.opensuse.org"
IBS_API = "https://api.suse.de"
GITEA_OPENSUSE_URL = "https://src.opensuse.org"
GITEA_SUSE_URL = "https://src.suse.de"
OBS_WEB = "https://build.opensuse.org"
IBS_WEB = "https://build.suse.de"


# ---------- Subprocess execution helper ----------


def run_cmd(cmd: List[str], timeout: int = 60) -> subprocess.CompletedProcess:
    """Run a subprocess command safely with timeout.
    Returns CompletedProcess with stdout/stderr."""
    try:
        return subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(
            cmd, 124, "", f"timed out after {timeout}s"
        )
    except FileNotFoundError:
        return subprocess.CompletedProcess(
            cmd, 127, "", f"{cmd[0]}: command not found"
        )


# ---------- URL Builders and Formatters ----------


def obs_request_url(rid: Any) -> str:
    """Canonical web URL for a build.opensuse.org request."""
    return f"{OBS_WEB}/request/show/{rid}"


def ibs_request_url(rid: Any) -> str:
    """Canonical web URL for a build.suse.de request."""
    return f"{IBS_WEB}/request/show/{rid}"


def gitea_pr_url(repo: str, number: Any, instance: str = "opensuse") -> str:
    """Canonical web URL for a Gitea pull request."""
    base = (
        GITEA_OPENSUSE_URL
        if instance.lower() in ("opensuse", "src.opensuse.org")
        else GITEA_SUSE_URL
    )
    return f"{base}/{repo}/pulls/{number}"


def request_url(
    kind: str, instance: str, rid: Any, repo: Optional[str] = None
) -> Optional[str]:
    """Build a canonical URL for any request or pull request."""
    inst_low = instance.lower()
    if kind.upper() == "PR" and repo:
        return gitea_pr_url(repo, rid, inst_low)
    elif kind.upper() == "SR":
        if inst_low in ("ibs", "suse", "build.suse.de", "api.suse.de"):
            return ibs_request_url(rid)
        return obs_request_url(rid)
    return None


def format_link(text: Any, url: Optional[str]) -> str:
    """Render markdown link '[text](url)' if url is present, else plain text."""
    return f"[{text}]({url})" if url else str(text)


# ---------- String, sanitization & summary helpers ----------


def clip(s: Any, n: int) -> str:
    """Clip string to n characters with ellipsis."""
    s = str(s)
    return (s[: n - 1] + "…") if len(s) > n else s


def sanitize_text(text: Optional[str]) -> str:
    """Escape control/bidi characters via _sanitize if available."""
    if not text:
        return ""
    if _sanitize is not None:
        try:
            return _sanitize.sanitize(text)
        except Exception:
            return text
    return text


def clean_summary(
    text: Optional[str],
    action: Optional[Dict[str, Any]] = None,
    max_len: int = 80,
) -> str:
    """Extract a clean, one-line summary from changelog entries, PR bodies,
    or action elements (stripping changelog date headers and bot boilerplate)."""
    if text:
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            if (
                line.startswith(("-", "=", "*"))
                and len(line) > 10
                and len(set(line)) <= 3
            ):
                continue
            low = line.lower()
            if (
                "forwarded pull request" in low
                or "referencing the following" in low
            ):
                continue
            if "automatic merge enabled" in low:
                continue
            if "@" in line and any(
                m in line
                for m in (
                    "Jan",
                    "Feb",
                    "Mar",
                    "Apr",
                    "May",
                    "Jun",
                    "Jul",
                    "Aug",
                    "Sep",
                    "Oct",
                    "Nov",
                    "Dec",
                )
            ):
                continue
            cleaned = line.lstrip("-*• ").strip()
            if cleaned:
                return clip(" ".join(cleaned.split()), max_len)
    if action is not None and isinstance(action, dict):
        atype = action.get("type", "")
        if atype == "add_role":
            person = action.get("person") or {}
            group = action.get("group") or {}
            role = (
                person.get("role")
                if person
                else (group.get("role") if group else "role")
            )
            who = (
                person.get("name")
                if person
                else (group.get("name") if group else "")
            )
            return f"Add {role} role for {who}".strip()
        elif atype == "delete":
            return "Delete request"
        elif atype:
            return f"{atype} request"
    return ""


# ---------- Preflight Authentication Checks ----------


def check_osc_auth(apiurl: str, user: Optional[str] = None) -> Tuple[bool, str]:
    """Check if osc can authenticate against apiurl.
    Returns (True, login) on success, or (False, error_reason) on failure."""
    cmd = ["osc", "-A", apiurl, "whois"]
    if user:
        cmd.append(user)
    res = run_cmd(cmd, timeout=30)
    if res.returncode == 0:
        out = res.stdout.strip()
        login = out.split(":")[0].strip() if ":" in out else (user or "configured")
        return True, login
    err = res.stderr.strip() or res.stdout.strip()
    return False, err or f"osc exited with returncode {res.returncode}"


def check_git_obs_auth() -> Dict[str, Tuple[bool, str]]:
    """Check if git-obs has configured logins.
    Returns dict {instance_alias: (is_configured, username_or_error)}."""
    res = run_cmd(["git-obs", "login", "list"], timeout=30)
    if res.returncode != 0:
        err = res.stderr.strip() or "git-obs login list failed"
        return {"opensuse": (False, err), "suse": (False, err)}

    out = res.stdout
    logins: Dict[str, Tuple[bool, str]] = {}
    curr_name = None
    curr_user = None
    for line in out.splitlines():
        line = line.strip()
        if not line:
            if curr_name:
                logins[curr_name] = (True, curr_user or "")
                curr_name, curr_user = None, None
            continue
        if line.startswith("Name"):
            parts = line.split(":", 1)
            if len(parts) == 2:
                curr_name = parts[1].strip()
        elif line.startswith("User"):
            parts = line.split(":", 1)
            if len(parts) == 2:
                curr_user = parts[1].strip()
    if curr_name:
        logins[curr_name] = (True, curr_user or "")

    result = {}
    if "opensuse" in logins:
        result["opensuse"] = logins["opensuse"]
    else:
        result["opensuse"] = (
            False,
            "no 'opensuse' entry in git-obs login list (configure with tea/git-obs)",
        )

    if "suse" in logins:
        result["suse"] = logins["suse"]
    else:
        result["suse"] = (
            False,
            "no 'suse' entry in git-obs login list (configure with tea/git-obs)",
        )

    return result


def preflight_check(instances: List[str], user: Optional[str] = None) -> None:
    """Strict preflight verification for osc and git-obs against requested instances.
    If unconfigured, aborts immediately with exit code 2.
    Instance names: 'obs', 'ibs', 'all'."""
    instances_norm = set()
    for inst in instances:
        if inst == "all":
            instances_norm.update(["obs", "ibs"])
        elif inst in ("obs", "ibs"):
            instances_norm.add(inst)

    errors = []
    # Check OBS
    if "obs" in instances_norm:
        ok_osc, reason_osc = check_osc_auth(OBS_API, user)
        if not ok_osc:
            errors.append(f"osc is not configured for OBS ({OBS_API}): {reason_osc}")

    # Check IBS
    if "ibs" in instances_norm:
        ok_osc, reason_osc = check_osc_auth(IBS_API, user)
        if not ok_osc:
            errors.append(f"osc is not configured for IBS ({IBS_API}): {reason_osc}")

    # Check git-obs logins
    git_logins = check_git_obs_auth()
    if "obs" in instances_norm:
        ok_gitea, reason_gitea = git_logins.get("opensuse", (False, "not found"))
        if not ok_gitea:
            errors.append(
                f"git-obs has no valid login for src.opensuse.org ('opensuse'): {reason_gitea}"
            )
    if "ibs" in instances_norm:
        ok_gitea, reason_gitea = git_logins.get("suse", (False, "not found"))
        if not ok_gitea:
            errors.append(
                f"git-obs has no valid login for src.suse.de ('suse'): {reason_gitea}"
            )

    if errors:
        sys.stderr.write("ERROR: Preflight authentication check failed:\n")
        for err in errors:
            sys.stderr.write(f"  - {err}\n")
        sys.stderr.write("Please configure credentials before running.\n")
        sys.exit(2)


# ---------- geectl Advisory Check ----------


def check_geectl_advisory(instances: List[str]) -> Optional[str]:
    """Check if geectl has credentials configured for requested instances.
    Returns advisory string if unconfigured, or None if configured."""
    res = run_cmd(["geectl", "config", "show"], timeout=10)
    if res.returncode != 0:
        return None

    try:
        data = json.loads(res.stdout)
    except Exception:
        return None

    unconfigured = []
    obs_auth = (data.get("obs_auth") or {}).get("status")
    gitea_auth = (data.get("gitea_auth") or {}).get("status")

    instances_norm = set()
    for inst in instances:
        if inst == "all":
            instances_norm.update(["obs", "ibs"])
        elif inst in ("obs", "ibs"):
            instances_norm.add(inst)

    if "obs" in instances_norm:
        if obs_auth != "configured":
            unconfigured.append("OBS (build.opensuse.org)")
        if gitea_auth != "configured":
            unconfigured.append("Gitea (src.opensuse.org)")

    instances_tbl = data.get("instances") or {}
    if "ibs" in instances_norm:
        if "api_suse_de" not in instances_tbl and "ibs" not in instances_tbl:
            unconfigured.append("IBS (build.suse.de)")

    if unconfigured:
        targets = ", ".join(unconfigured)
        return (
            f"NOTE: geectl is unconfigured for {targets}. "
            "Configuring geectl credentials will accelerate future batch queries."
        )
    return None


# ---------- osc & git-obs API Helpers ----------


def osc_api(apiurl: str, path: str, timeout: int = 60) -> Optional[str]:
    """Execute 'osc -A <apiurl> api <path>'.
    Returns response stdout as text, or None on failure."""
    cmd = ["osc", "-A", apiurl, "api", path]
    res = run_cmd(cmd, timeout=timeout)
    if res.returncode != 0:
        sys.stderr.write(
            f"WARNING: osc -A {apiurl} api {path} failed (rc={res.returncode}): "
            f"{res.stderr.strip()}\n"
        )
        return None
    return res.stdout


def git_obs_api(login: str, path: str, timeout: int = 60) -> Any:
    """Execute 'git-obs -G <login> api <path>'.
    Parses and returns JSON response, or None on failure."""
    cmd = ["git-obs", "-G", login, "api", path]
    res = run_cmd(cmd, timeout=timeout)
    if res.returncode != 0:
        sys.stderr.write(
            f"WARNING: git-obs -G {login} api {path} failed (rc={res.returncode}): "
            f"{res.stderr.strip()}\n"
        )
        return None
    try:
        stdout = res.stdout
        idx_bracket = stdout.find("[")
        idx_brace = stdout.find("{")
        start_idx = -1
        if idx_bracket != -1 and idx_brace != -1:
            start_idx = min(idx_bracket, idx_brace)
        elif idx_bracket != -1:
            start_idx = idx_bracket
        elif idx_brace != -1:
            start_idx = idx_brace

        if start_idx != -1:
            return json.loads(stdout[start_idx:])
        return json.loads(stdout)
    except Exception as e:
        sys.stderr.write(
            f"WARNING: Failed to parse JSON from git-obs -G {login} api {path}: {e}\n"
        )
        return None
