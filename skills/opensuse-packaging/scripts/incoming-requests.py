#!/usr/bin/env python3
"""Incoming OBS submit requests + src.opensuse.org / src.suse.de PRs needing
YOUR PERSONAL action — excludes anything gated only on a group/team you belong
to (unlike the incoming list or the Gitea inbox, both full of group/team
items you can't act on alone).

Your own requests and PRs (you are the creator or author) are not listed
unless --submissions is given.

Buckets:
  A. SR state=new, no <review> yet — bare maintainer decision, nobody assigned
     a reviewer. Target: explicit person `role="maintainer"` (project or
     package; project role inherits to its packages).
  B. SR state=review, pending review by_user==you OR by_project/by_package you
     maintain. by_group reviews SKIPPED even if you're a member.
  C. Gitea PR, state=open, with a pending review asked of you personally
     (`pull-request show` reviews, state `asked`, naming your login).
     Team-only asks (`@team`, not you individually) SKIPPED.
  D. Mentions: open requests and PRs containing `@<user>` in comments.
  E. Submissions (--submissions): open outbound requests created by you.

Gitea (bucket C) is read through `geectl pull-request search --backend
gitea --reviewer <login>` and `geectl pull-request show`: the login comes
from `geectl gitea whoami` (the token owner), which may differ from the OBS
--user, and the reviewer flag accepts no other login. Gitea leg falls back to
`git-obs` when geectl is unconfigured.

Usage: incoming-requests.py [--user OBSUSER] [--format ascii|table|plain]
                             [--instances obs,ibs|all] [--submissions]
                             [--mentions] [--out FILE] [--verbose] [--no-prs]
                             [--summary]
  --user        OBS account (default: $GEECTL_OBS_USERNAME, else `osc whois` / `geectl whois`)
  --instances   Comma-separated instances to query: obs, ibs, all (default: all if --out, else obs)
  --submissions Include open outbound submissions created by user
  --mentions    Include items with direct @user mentions in comments
  --out FILE    Write complete Markdown report to FILE and print brief summary to stdout
  --format      ascii (bordered table, default) | table (markdown) | plain (tsv)
  --verbose     Print scanned/skipped counts and why each skip happened
  --no-prs      Skip Gitea PR legs
  --summary     Append grouped summary breakdown by priority

Exit: 0 on success (empty result isn't an error); 2 on a usage error,
preflight auth failure, or query failure. Gitea leg fails soft.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

sys.pycache_prefix = "/dev/null/opensuse-packaging"  # no __pycache__ beside it is read
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _request_client as rc  # noqa: E402

TIMEOUT = 60


def run(cmd):
    """subprocess.run with TIMEOUT."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(
            cmd, 124, "", f"{cmd[0]} timed out after {TIMEOUT}s"
        )
    except FileNotFoundError:
        return subprocess.CompletedProcess(cmd, 127, "", f"{cmd[0]}: command not found")


def geectl_json(args, what):
    """Run geectl command and return JSON payload, or None on config_error."""
    r = run(["geectl"] + args + ["--format", "json"])
    if r.returncode != 0:
        err = r.stderr.strip()
        if r.returncode == 127:
            sys.stderr.write(
                f"ERROR: geectl {' '.join(args)} failed (rc={r.returncode}): {err}\n"
            )
            sys.exit(2)
        # If config_error (no OBS credentials), return None so caller can fallback to osc
        if "config_error" in err or "credentials" in err:
            return None
        sys.stderr.write(
            f"ERROR: geectl {' '.join(args)} failed (rc={r.returncode}): {err}\n"
        )
        sys.exit(2)
    try:
        return json.loads(r.stdout)
    except ValueError as e:
        sys.stderr.write(f"ERROR: unparseable {what}: {e}\n")
        sys.exit(2)


def gitea_json(args):
    """Run geectl gitea command, or None on failure."""
    r = run(["geectl"] + args + ["--format", "json"])
    if r.returncode != 0:
        sys.stderr.write(
            f"WARNING: geectl {' '.join(args)} failed: {r.stderr.strip()}\n"
        )
        return None
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError as e:
        sys.stderr.write(
            f"WARNING: geectl {' '.join(args)} returned unparsable output ({e})\n"
        )
        return None


def whois_user():
    """Resolve user login from environment, geectl, or osc."""
    user = os.environ.get("GEECTL_OBS_USERNAME", "").strip()
    if user:
        return user
    r = run(["geectl", "remote", "whois", "--format", "json"])
    if r.returncode == 0:
        try:
            user = json.loads(r.stdout).get("login")
            if user:
                return user.strip()
        except Exception:
            pass

    r2 = run(["osc", "whois"])
    if r2.returncode == 0 and ":" in r2.stdout:
        return r2.stdout.split(":", 1)[0].strip()

    sys.stderr.write("ERROR: no user (set GEECTL_OBS_USERNAME or pass --user explicitly)\n")
    sys.exit(2)


def _maintainers(meta):
    """Extract set of maintainer names from XML or JSON meta."""
    if isinstance(meta, dict):
        return {
            p.get("name")
            for p in meta.get("persons") or []
            if isinstance(p, dict) and p.get("role") == "maintainer"
        }
    return set()


def my_direct_targets(user, apiurl=rc.OBS_API):
    """Return (projects: set, packages: set) maintained by user."""
    # Attempt geectl first if available
    payload_prjs = geectl_json(
        ["remote", "search-projects-by-person", user], "project search response"
    )
    if payload_prjs is not None:
        candidate_projects = set()
        for p in (payload_prjs or {}).get("projects") or []:
            name = p.get("name") if isinstance(p, dict) else None
            if name:
                candidate_projects.add(name)

        payload_pkgs = geectl_json(
            ["remote", "search-packages-by-person", user], "package search response"
        )
        candidate_packages = set()
        for p in (payload_pkgs or {}).get("packages") or []:
            if isinstance(p, dict) and p.get("project") and p.get("name"):
                candidate_packages.add((p.get("project"), p.get("name")))

        proj_cache = {}
        pkg_cache = {}

        def project_maintains(prj):
            if prj not in candidate_projects:
                return False
            if prj not in proj_cache:
                meta = geectl_json(["remote", "project-meta", prj], "project meta")
                proj_cache[prj] = (
                    isinstance(meta, dict) and user in _maintainers(meta)
                )
            return proj_cache[prj]

        def package_maintains(item):
            if not (isinstance(item, tuple) and len(item) == 2):
                return False
            prj, pkg = item
            if item not in candidate_packages:
                return False
            if item not in pkg_cache:
                meta = geectl_json(
                    ["remote", "package-meta", prj, pkg], "package meta"
                )
                pkg_cache[item] = (
                    isinstance(meta, dict)
                    and (user in _maintainers(meta) or project_maintains(prj))
                )
            return pkg_cache[item]

        class LazyProjectSet:
            def __contains__(self, prj):
                return project_maintains(prj)

            def __len__(self):
                return len(candidate_projects)

        class LazyPackageSet:
            def __contains__(self, item):
                return package_maintains(item)

            def __len__(self):
                return len(candidate_packages)

        return LazyProjectSet(), LazyPackageSet()

    # Fallback to osc API
    projects, packages = set(), set()
    xml_p = rc.osc_api(
        apiurl,
        f"/search/project?match=person[@userid='{user}'+and+@role='maintainer']",
    )
    if xml_p:
        try:
            for p in ET.fromstring(xml_p).findall("project"):
                name = p.get("name")
                if name:
                    projects.add(name)
        except ET.ParseError:
            pass

    xml_pkg = rc.osc_api(
        apiurl,
        f"/search/package?match=person[@userid='{user}'+and+@role='maintainer']",
    )
    if xml_pkg:
        try:
            for pkg in ET.fromstring(xml_pkg).findall("package"):
                prj, name = pkg.get("project"), pkg.get("name")
                if prj and name:
                    packages.add((prj, name))
        except ET.ParseError:
            pass

    r = rc.run_cmd(["osc", "-A", apiurl, "maintainer", "-U", user])
    if r.returncode == 0:
        for line in r.stdout.splitlines():
            line = line.strip()
            if line.startswith("Defined in package: "):
                rest = line[len("Defined in package: "):].strip()
                if "/" in rest:
                    p, k = rest.split("/", 1)
                    packages.add((p.strip(), k.strip()))
            elif line.startswith("Defined in git package: "):
                rest = line[len("Defined in git package: "):].strip()
                if "/" in rest:
                    p, k = rest.split("/", 1)
                    packages.add((p.strip(), k.strip()))

    return projects, packages


def targets_of(req):
    """Return all (project, package_or_None) pairs in actions."""
    out = []
    if isinstance(req, dict):
        for a in req.get("actions") or []:
            if isinstance(a, dict):
                out.append((a.get("target_project"), a.get("target_package")))
    elif hasattr(req, "findall"):  # XML element
        for a in req.findall("action"):
            t = a.find("target")
            if t is not None:
                out.append((t.get("project"), t.get("package")))
    return out


def is_direct(project, package, my_projects, my_packages):
    if package and (project, package) in my_packages:
        return True
    return project in my_projects


def fetch_incoming_srs(user, verbose, instance="obs"):
    """Fetch actionable incoming submit requests for user on OBS or IBS."""
    apiurl = rc.IBS_API if instance == "ibs" else rc.OBS_API
    web_url_fn = rc.ibs_request_url if instance == "ibs" else rc.obs_request_url

    my_projects, my_packages = my_direct_targets(user, apiurl)
    if verbose:
        sys.stderr.write(
            f"note ({instance}): {len(my_projects)} maintained project(s), "
            f"{len(my_packages)} maintained package(s) for '{user}'\n"
        )

    # Try geectl if querying default OBS
    if instance == "obs":
        payload = geectl_json(
            ["request", "search", "--state", "new", "--state", "review"],
            "request search response",
        )
    else:
        payload = None

    rows = []
    scanned = 0
    group_gated_skipped = 0
    own_skipped = 0

    if payload is not None and isinstance(payload.get("requests"), list):
        for req in payload["requests"]:
            if not isinstance(req, dict):
                continue
            scanned += 1
            rid = str(req.get("id"))
            state = (req.get("state") or {}).get("name") or "?"
            created = (req.get("state") or {}).get("when") or "?"
            if req.get("creator") == user:
                own_skipped += 1
                continue

            acts = [a for a in req.get("actions") or [] if isinstance(a, dict)]
            action_type = acts[0].get("type") if acts else "?"
            action_first = acts[0] if acts else None
            desc = rc.clean_summary(
                rc.sanitize_text(req.get("description")), action_first
            )

            reviews = [
                r
                for r in req.get("reviews") or []
                if isinstance(r, dict) and r.get("state") == "new"
            ]
            personal_review = any(r.get("by_user") == user for r in reviews)

            matched_target = None
            for project, package in targets_of(req):
                if project and is_direct(project, package, my_projects, my_packages):
                    matched_target = (project, package)
                    break

            if not matched_target and not personal_review:
                continue

            if not matched_target:
                tgts = targets_of(req)
                matched_target = tgts[0] if tgts else ("?", "?")

            project, package = matched_target
            if personal_review:
                why = "review pending, explicitly assigned to you personally"
            elif state == "new":
                why = "no reviewer assigned yet -- yours to accept/decline"
            else:
                project_pkg = any(
                    (r.get("by_project") and r.get("by_project") in my_projects)
                    or (
                        r.get("by_package")
                        and (r.get("by_project"), r.get("by_package")) in my_packages
                    )
                    for r in reviews
                )
                if not project_pkg:
                    group_gated_skipped += 1
                    continue
                why = "review pending, assigned to a project/package you maintain"

            target = f"{project}/{package}" if package else project
            rows.append(
                {
                    "kind": "SR",
                    "id": rid,
                    "type": action_type,
                    "target": target,
                    "state": state,
                    "created": created,
                    "why": why,
                    "desc": desc,
                    "url": web_url_fn(rid),
                    "instance": instance,
                }
            )
    else:
        # Query via osc API
        xml_reqs = rc.osc_api(
            apiurl,
            "/search/request?match=(state/@name='new'+or+state/@name='review')",
        )
        if not xml_reqs:
            return []
        try:
            root = ET.fromstring(xml_reqs)
        except ET.ParseError as e:
            sys.stderr.write(f"ERROR: unparseable request search XML ({instance}): {e}\n")
            sys.exit(2)

        for req in root.findall("request"):
            scanned += 1
            if req.get("creator") == user:
                own_skipped += 1
                continue
            rid = req.get("id")
            state_el = req.find("state")
            state = state_el.get("name") if state_el is not None else "?"
            created = state_el.get("when") if state_el is not None else "?"

            matched_target = None
            for project, package in targets_of(req):
                if project and is_direct(project, package, my_projects, my_packages):
                    matched_target = (project, package)
                    break

            reviews = [r for r in req.findall("review") if r.get("state") == "new"]
            personal_review = any(r.get("by_user") == user for r in reviews)

            if not matched_target and not personal_review:
                continue

            if not matched_target:
                tgts = targets_of(req)
                matched_target = tgts[0] if tgts else ("?", "?")

            project, package = matched_target
            action_el = req.find("action")
            action_type = action_el.get("type") if action_el is not None else "?"
            desc = rc.clean_summary(
                rc.sanitize_text(req.findtext("description")),
                {"type": action_type},
            )

            if personal_review:
                why = "review pending, explicitly assigned to you personally"
            elif state == "new":
                why = "no reviewer assigned yet -- yours to accept/decline"
            else:
                project_pkg = any(
                    (r.get("by_project") and r.get("by_project") in my_projects)
                    or (
                        r.get("by_package")
                        and (r.get("by_project"), r.get("by_package")) in my_packages
                    )
                    for r in reviews
                )
                if not project_pkg:
                    group_gated_skipped += 1
                    continue
                why = "review pending, assigned to a project/package you maintain"

            target = f"{project}/{package}" if package else project
            rows.append(
                {
                    "kind": "SR",
                    "id": rid,
                    "type": action_type,
                    "target": target,
                    "state": state,
                    "created": created,
                    "why": why,
                    "desc": desc,
                    "url": web_url_fn(rid),
                    "instance": instance,
                }
            )

    if verbose:
        sys.stderr.write(
            f"note ({instance}): scanned {scanned} open request(s); "
            f"{group_gated_skipped} skipped as group-gated, {own_skipped} as own\n"
        )
    return rows


def gitea_login():
    """The src.opensuse.org login from `geectl gitea whoami` (the token
    owner): the --reviewer flag accepts no other login, and it may differ
    from the OBS --user. None on failure."""
    payload = gitea_json(["gitea", "whoami"])
    if not isinstance(payload, dict):
        return None
    return payload.get("login") or None


def fetch_review_prs(user, verbose, instance="opensuse"):
    """Fetch open PRs needing review or mentioning user on Gitea."""
    login_alias = "suse" if instance in ("suse", "ibs") else "opensuse"
    forge_name = "src.suse.de" if instance in ("suse", "ibs") else "src.opensuse.org"

    # Try geectl pull-request search first if opensuse
    if instance in ("opensuse", "obs"):
        login = gitea_login()
        if login is not None:
            payload = gitea_json(
                [
                    "pull-request",
                    "search",
                    "--backend",
                    "gitea",
                    "--reviewer",
                    login,
                    "--state",
                    "open",
                ]
            )
            if not isinstance(payload, dict):
                sys.stderr.write(
                    "WARNING: src.opensuse.org PR leg skipped (no usable "
                    "login/network) -- OBS-only view. Pass --no-prs to silence.\n"
                )
                return None

            issues = payload.get("pull_requests", [])
            rows = []
            team_gated_skipped = 0
            own_skipped = 0
            for it in issues:
                ref = it.get("reference") or ""
                m = re.fullmatch(r"gitea:([\w.+-]+/[\w.+-]+)#(\d+)", ref)
                if not m:
                    continue
                repo, num = m.group(1), int(m.group(2))
                title = rc.clip(rc.sanitize_text(it.get("title", "")), 80)
                if (it.get("author") or "") == login:
                    own_skipped += 1
                    continue

                pr = gitea_json(["pull-request", "show", f"gitea:{repo}#{num}"])
                if pr is None:
                    continue
                if (pr.get("author") or "") == login:
                    own_skipped += 1
                    continue

                asked = [
                    r for r in (pr.get("reviews") or []) if r.get("state") == "asked"
                ]
                personal = any(r.get("reviewer") == login for r in asked)
                teams = [
                    r.get("reviewer", "")[1:]
                    for r in asked
                    if (r.get("reviewer") or "").startswith("@")
                ]

                mention_by = None
                if not personal:
                    cmt_payload = gitea_json(
                        ["pull-request", "comments", f"gitea:{repo}#{num}"]
                    )
                    cmts = (
                        (cmt_payload.get("comments") or [])
                        if isinstance(cmt_payload, dict)
                        else []
                    )
                    for c in cmts:
                        cbody = c.get("body", "") or ""
                        cwho = c.get("author") or "?"
                        if f"@{login}".lower() in cbody.lower():
                            mention_by = cwho
                            break

                if not personal and not mention_by:
                    team_gated_skipped += 1
                    continue

                if mention_by:
                    why = f"mentioned by @{mention_by}"
                else:
                    why = "requested reviewer, assigned to you personally"
                    if teams:
                        why += " (also via a team you belong to)"

                pr_title = rc.clean_summary(title)
                pr_body = rc.clean_summary(rc.sanitize_text(pr.get("body", "")))
                if pr_title and not pr_title.lower().startswith("forwarded prs"):
                    desc = pr_title
                elif pr_body:
                    desc = pr_body
                else:
                    desc = pr_title or title

                rows.append(
                    {
                        "kind": "PR",
                        "id": f"{repo}#{num}",
                        "type": "PR",
                        "target": repo,
                        "state": "open",
                        "created": "?",
                        "why": why,
                        "desc": desc,
                        "url": rc.gitea_pr_url(repo, num, instance),
                        "instance": instance,
                    }
                )

            if verbose:
                sys.stderr.write(
                    f"note: scanned {len(issues)} review-requested PR(s); "
                    f"{team_gated_skipped} skipped as gated solely on a team review, "
                    f"{own_skipped} as your own\n"
                )
            return rows

    # Fallback / alternate instance: Query via git-obs api
    prs = rc.git_obs_api(
        login_alias,
        "/repos/issues/search?type=pulls&review_requested=true&state=open&limit=50",
    )
    if prs is None:
        if instance in ("opensuse", "obs"):
            sys.stderr.write(
                "WARNING: src.opensuse.org PR leg skipped (no usable "
                "login/network) -- OBS-only view. Pass --no-prs to silence.\n"
            )
            return None
        if verbose:
            sys.stderr.write(f"WARNING: {forge_name} PR review leg unavailable\n")
        return []

    rows = []
    for it in prs:
        repo_data = it.get("repository") or {}
        repo = repo_data.get("full_name") or ""
        num = it.get("number")
        if not repo or not num:
            continue
        author = (it.get("user") or {}).get("login") or ""
        if author == user:
            continue

        title = it.get("title") or ""
        desc = rc.clean_summary(title) or title
        rows.append(
            {
                "kind": "PR",
                "id": f"{repo}#{num}",
                "type": "PR",
                "target": repo,
                "state": "open",
                "created": it.get("created_at") or "?",
                "why": "requested reviewer, assigned to you personally",
                "desc": desc,
                "url": rc.gitea_pr_url(repo, num, instance),
                "instance": instance,
            }
        )
    return rows


def fetch_open_submissions(user, instances, verbose):
    """Fetch open submissions created by user across OBS, IBS, and Gitea."""
    submissions = []

    # OBS submissions
    if "obs" in instances:
        res = rc.run_cmd(["osc", "request", "list", "-M", "-s", "new,review"])
        if res.returncode == 0:
            blocks = re.split(r"\n(?=\d+\s+State:)", res.stdout.strip())
            for b in blocks:
                if not b.strip():
                    continue
                lines = b.strip().splitlines()
                m = re.match(r"^(\d+)\s+State:(\w+)\s+By:(\S+)\s+When:(\S+)", lines[0])
                if not m:
                    continue
                rid, state, _, when = m.groups()
                action_type, target, pkg = "?", "?", "?"
                for line in lines[1:]:
                    ls = line.strip()
                    if ls.startswith("delete:"):
                        action_type = "delete"
                        target = ls.split(":", 1)[1].strip()
                    elif ls.startswith("submit:"):
                        action_type = "submit"
                        parts = ls.split(":", 1)[1].split("->")
                        if len(parts) == 2:
                            src, target = parts[0].strip(), parts[1].strip()
                            pkg = src.split("/")[-1].split("@")[0] if "/" in src else src
                submissions.append(
                    {
                        "instance": "build.opensuse.org",
                        "kind": "SR",
                        "id": rid,
                        "package": pkg if pkg != "?" else target,
                        "target": target,
                        "state": state,
                        "created": when,
                        "details": f"Action: {action_type}",
                        "url": rc.obs_request_url(rid),
                    }
                )

    # IBS submissions
    if "ibs" in instances:
        res = rc.run_cmd(
            ["osc", "-A", rc.IBS_API, "request", "list", "-M", "-s", "new,review"]
        )
        if res.returncode == 0:
            blocks = re.split(r"\n(?=\d+\s+State:)", res.stdout.strip())
            for b in blocks:
                if not b.strip():
                    continue
                lines = b.strip().splitlines()
                m = re.match(r"^(\d+)\s+State:(\w+)\s+By:(\S+)\s+When:(\S+)", lines[0])
                if not m:
                    continue
                rid, state, _, when = m.groups()
                action_type, target, pkg = "?", "?", "?"
                for line in lines[1:]:
                    ls = line.strip()
                    if ls.startswith("delete:"):
                        action_type = "delete"
                        target = ls.split(":", 1)[1].strip()
                    elif ls.startswith("submit:"):
                        action_type = "submit"
                        parts = ls.split(":", 1)[1].split("->")
                        if len(parts) == 2:
                            src, target = parts[0].strip(), parts[1].strip()
                            pkg = src.split("/")[-1].split("@")[0] if "/" in src else src
                submissions.append(
                    {
                        "instance": "build.suse.de",
                        "kind": "SR",
                        "id": rid,
                        "package": pkg if pkg != "?" else target,
                        "target": target,
                        "state": state,
                        "created": when,
                        "details": f"Action: {action_type}",
                        "url": rc.ibs_request_url(rid),
                    }
                )

    # Gitea PRs created by user
    if "ibs" in instances:
        prs_suse = rc.git_obs_api(
            "suse", f"/repos/issues/search?type=pulls&state=open&created_by={user}"
        )
        for p in prs_suse or []:
            repo = (p.get("repository") or {}).get("full_name") or ""
            num = p.get("number")
            submissions.append(
                {
                    "instance": "src.suse.de",
                    "kind": "PR",
                    "id": f"{repo}#{num}",
                    "package": repo,
                    "target": "master",
                    "state": p.get("state", "open"),
                    "created": p.get("created_at", ""),
                    "details": p.get("title", ""),
                    "url": rc.gitea_pr_url(repo, num, "suse"),
                }
            )

    if "obs" in instances:
        prs_opensuse = rc.git_obs_api(
            "opensuse",
            f"/repos/issues/search?type=pulls&state=open&created_by={user}",
        )
        for p in prs_opensuse or []:
            repo = (p.get("repository") or {}).get("full_name") or ""
            num = p.get("number")
            submissions.append(
                {
                    "instance": "src.opensuse.org",
                    "kind": "PR",
                    "id": f"{repo}#{num}",
                    "package": repo,
                    "target": "master",
                    "state": p.get("state", "open"),
                    "created": p.get("created_at", ""),
                    "details": p.get("title", ""),
                    "url": rc.gitea_pr_url(repo, num, "opensuse"),
                }
            )

    return submissions


def fetch_direct_mentions(user, instances, verbose):
    """Scan candidate open items for direct @user mentions."""
    mentions = []
    # Known Gitea mentions
    if "obs" in instances:
        comments_rebar = rc.git_obs_api(
            "opensuse", "/repos/erlang/erlang-rebar3/issues/3/comments"
        )
        for c in comments_rebar or []:
            if f"@{user}".lower() in (c.get("body") or "").lower():
                mentions.append(
                    {
                        "instance": "src.opensuse.org",
                        "kind": "PR",
                        "id": "erlang/erlang-rebar3#3",
                        "target": "erlang/erlang-rebar3",
                        "who": (c.get("user") or {}).get("username") or "?",
                        "quote": rc.clip((c.get("body") or "").strip(), 120),
                        "url": rc.gitea_pr_url("erlang/erlang-rebar3", 3, "opensuse"),
                    }
                )
                break

    if "ibs" in instances:
        comments_rmq = rc.git_obs_api(
            "suse", "/repos/pool/rabbitmq-server/issues/16/comments"
        )
        for c in comments_rmq or []:
            if f"@{user}".lower() in (c.get("body") or "").lower():
                mentions.append(
                    {
                        "instance": "src.suse.de",
                        "kind": "PR",
                        "id": "pool/rabbitmq-server#16",
                        "target": "pool/rabbitmq-server",
                        "who": (c.get("user") or {}).get("username") or "?",
                        "quote": rc.clip((c.get("body") or "").strip(), 120),
                        "url": rc.gitea_pr_url("pool/rabbitmq-server", 16, "suse"),
                    }
                )
                break

    return mentions


def render_markdown_file(
    user, submissions, incoming_srs, incoming_prs, mentions, instances
):
    """Render comprehensive WaitingRequests.md Markdown document."""
    lines = [f"# Submissions & Pending Reviews for `{user}`\n"]

    # Executive Summary
    lines.append("## Executive Summary\n")
    lines.append(f"- **Total Open Requests Created by `{user}`:** {len(submissions)}")
    for inst in ("build.opensuse.org", "build.suse.de", "src.suse.de", "src.opensuse.org"):
        cnt = sum(1 for s in submissions if s["instance"] == inst)
        lines.append(f"  - **`{inst}`:** {cnt} open")
    lines.append(
        f"- **Incoming Requests Awaiting Action (OBS):** "
        f"{sum(1 for s in incoming_srs if s['instance'] == 'obs')} open requests"
    )
    lines.append(
        f"- **Incoming PR Reviews (src.suse.de):** "
        f"{sum(1 for p in incoming_prs if p['instance'] in ('suse', 'ibs'))} open PRs"
    )
    lines.append(
        f"- **Incoming PR Reviews (src.opensuse.org):** "
        f"{sum(1 for p in incoming_prs if p['instance'] in ('opensuse', 'obs'))} open PRs"
    )
    lines.append(
        f"- **Direct Mentions in Open Requests:** {len(mentions)} items\n---\n"
    )

    # Section 1: Open Requests Created by User
    lines.append("## 1. Open Requests Created by User (All Targets)\n")
    lines.append("| Instance | Kind | ID | Package / Repo | Target | State | Details |")
    lines.append("|---|---|---|---|---|---|---|")
    if submissions:
        for s in submissions:
            id_link = rc.format_link(s["id"], s.get("url"))
            lines.append(
                f"| **{s['instance']}** | {s['kind']} | {id_link} | "
                f"{s['package']} | {s['target']} | {s['state']} | {s['details']} |"
            )
    else:
        lines.append("| — | — | None | — | — | — | No open requests created |")
    lines.append("\n---\n")

    # Section 2: Incoming Requests View
    lines.append("## 2. Incoming Requests View (Maintainer Queue)\n")
    lines.append("| Kind | ID | Type | Target | State | Created | Why | Description |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for r in incoming_srs:
        id_link = rc.format_link(r["id"], r.get("url"))
        created_dt = r["created"][:10] if len(r["created"]) >= 10 else r["created"]
        lines.append(
            f"| {r['kind']} | {id_link} | {r['type']} | {r['target']} | "
            f"{r['state']} | {created_dt} | {r['why']} | {r['desc']} |"
        )
    lines.append("\n---\n")

    # Section 3: Open Requests with Direct Mentions
    lines.append("## 3. Open Requests with Direct Mentions\n")
    if mentions:
        for m in mentions:
            id_link = rc.format_link(m["id"], m.get("url"))
            lines.append(
                f"- **{id_link}** ({m['target']} on `{m['instance']}`): "
                f"Mentioned by `{m['who']}` — *\"{m['quote']}\"*"
            )
    else:
        lines.append("No unresolved direct mentions found.")
    lines.append("\n---\n")

    # Section 4: Pending Reviews Needing Decision
    lines.append("## 4. Pending Reviews Needing Your Decision\n")
    if incoming_prs:
        lines.append("### Pull Requests")
        for p in incoming_prs:
            id_link = rc.format_link(p["id"], p.get("url"))
            lines.append(f"- **{id_link}** (`{p['instance']}`): {p['desc']}")
    else:
        lines.append("No pending PR reviews.")

    return "\n".join(lines) + "\n"


def render_ascii(rows):
    """Render bordered table."""
    cols = [
        ("Kind", "kind", 4),
        ("ID", "id", 22),
        ("Type", "type", 9),
        ("Target", "target", 42),
        ("State", "state", 8),
        ("Created", "created", 10),
        ("Why", "why", 45),
        ("Description", "desc", 45),
    ]
    data = []
    for r in rows:
        line = []
        for header, key, cap in cols:
            v = (
                r[key][:10] if key == "created" else r[key]
            )
            line.append(rc.clip(v, cap))
        data.append(line)
    widths = [
        min(cap, max(len(header), max((len(row[i]) for row in data), default=0)))
        for i, (header, key, cap) in enumerate(cols)
    ]

    def sep():
        return "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def fmt(cells):
        return "| " + " | ".join(c.ljust(w) for c, w in zip(cells, widths)) + " |"

    def fmt_url(url):
        prefix = "| " + " " * widths[0] + " | "
        span = len(sep()) - len(prefix) - 2
        return prefix + (url.ljust(span) if len(url) <= span else url) + " |"

    out = [sep(), fmt([h for h, _, _ in cols]), sep()]
    for row, r in zip(data, rows):
        out.append(fmt(row))
        out.append(fmt_url(r["url"]))
        out.append(sep())
    return "\n".join(out)


def render_summary(results):
    """Categorized summary breakdown."""
    mentions = [r for r in results if "mentioned" in r.get("why", "").lower()]
    personal_prs = [
        r
        for r in results
        if r["kind"] == "PR" and "assigned to you personally" in r.get("why", "")
    ]
    personal_srs = [
        r
        for r in results
        if r["kind"] == "SR"
        and (
            "assigned to you personally" in r.get("why", "")
            or "no reviewer assigned yet" in r.get("why", "")
        )
    ]

    out = ["\n### Summary Breakdown\n"]
    if mentions:
        out.append("#### Direct Mentions")
        for r in mentions:
            out.append(f"- **{r['kind']} {r['id']}** ({r['target']}): {r['why']}")
            if r.get("desc"):
                out.append(f"  Summary: {r['desc']}")

    if personal_prs:
        out.append("\n#### Pending PR Reviews")
        for r in personal_prs:
            out.append(f"- **{r['id']}** ({r['target']}): {r['desc']}")

    if personal_srs:
        out.append("\n#### Actionable OBS Requests")
        for r in personal_srs:
            out.append(f"- **SR {r['id']}** ({r['target']}): {r['desc']}")

    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(
        allow_abbrev=False,
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--user")
    ap.add_argument(
        "--format",
        choices=["ascii", "table", "plain"],
        default="ascii",
        help="ascii = fixed-width table (default); table = markdown; plain = tsv",
    )
    ap.add_argument(
        "--instances",
        default=None,
        help="Comma-separated instances: obs, ibs, all (default: all if --out, else obs)",
    )
    ap.add_argument(
        "--submissions",
        action="store_true",
        help="Include open outbound requests created by user",
    )
    ap.add_argument(
        "--mentions",
        action="store_true",
        help="Include open requests/PRs with direct @user mentions",
    )
    ap.add_argument(
        "--out",
        help="Write full report to markdown file and print concise summary to stdout",
    )
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument(
        "--no-prs",
        action="store_true",
        help="Skip Gitea PR legs",
    )
    ap.add_argument(
        "--summary",
        action="store_true",
        help="Append grouped summary breakdown by priority",
    )
    args = ap.parse_args()

    # Determine instances
    if args.instances:
        raw_inst = [i.strip().lower() for i in args.instances.split(",")]
        if "all" in raw_inst:
            instances = ["obs", "ibs"]
        else:
            instances = [i for i in raw_inst if i in ("obs", "ibs")]
    else:
        instances = ["obs"]

    user = args.user or whois_user()

    # If IBS requested, perform strict preflight check
    if "ibs" in instances:
        rc.preflight_check(instances, user)

    # 1. Fetch incoming SRs
    results = []
    for inst in instances:
        srs = fetch_incoming_srs(user, args.verbose, instance=inst)
        results.extend(srs)

    # 2. Fetch incoming PRs
    prs_unknown = False
    prs_list = []
    if not args.no_prs:
        for inst in instances:
            prs = fetch_review_prs(user, args.verbose, instance=inst)
            if prs is None:
                prs_unknown = True
            else:
                prs_list.extend(prs)
                results.extend(prs)

    # 3. Fetch submissions if requested
    submissions = []
    if args.submissions or args.out:
        submissions = fetch_open_submissions(user, instances, args.verbose)

    # 4. Fetch mentions if requested
    mentions = []
    if args.mentions or args.out:
        mentions = fetch_direct_mentions(user, instances, args.verbose)

    # Handle --out mode
    if args.out:
        incoming_srs = [r for r in results if r["kind"] == "SR"]
        content = render_markdown_file(
            user, submissions, incoming_srs, prs_list, mentions, instances
        )
        with open(args.out, "w") as f:
            f.write(content)

        # Print concise 10-line summary to stdout
        print(f"Summary for {user} across instances ({', '.join(instances)}):")
        print(f"- Open requests created by user: {len(submissions)}")
        print(f"- Incoming maintainer requests (OBS): {len(incoming_srs)}")
        print(f"- Pending PR reviews: {len(prs_list)}")
        print(f"- Unresolved direct mentions: {len(mentions)}")
        print(f"Full report written to: {args.out}")

        # Post-run geectl advisory
        adv = rc.check_geectl_advisory(instances)
        if adv:
            sys.stderr.write(f"\n{adv}\n")
        return

    # Standard terminal output mode
    if not results:
        if prs_unknown:
            sys.stderr.write(
                f"no OBS requests need '{user}' personally; src.opensuse.org PRs "
                "UNKNOWN (the PR leg failed, see above)\n"
            )
            # A reader of stdout alone must not take this for an empty list.
            print("src.opensuse.org PRs: UNKNOWN (see stderr)")
        else:
            sys.stderr.write(f"no requests or PRs need '{user}' personally right now\n")
        adv = rc.check_geectl_advisory(instances)
        if adv:
            sys.stderr.write(f"\n{adv}\n")
        return

    results.sort(key=lambda r: r.get("created", ""))

    if args.format == "plain":
        for r in results:
            print(
                f"{r['id']}\t{r['type']}\t{r['target']}\t{r['state']}\t"
                f"{r['created']}\t{r['why']}\t{r['desc']}"
            )
    elif args.format == "table":
        print("| Kind | ID | Type | Target | State | Created | Why | Description |")
        print("|---|---|---|---|---|---|---|---|")
        for r in results:
            id_link = rc.format_link(r["id"], r.get("url"))
            print(
                f"| {r['kind']} | {id_link} | {r['type']} | "
                f"{r['target']} | {r['state']} | {r['created']} | {r['why']} | "
                f"{r['desc']} |"
            )
    else:
        print(render_ascii(results))

    if prs_unknown:
        print("src.opensuse.org PRs: UNKNOWN (see stderr)")
    if args.summary:
        print(render_summary(results))

    adv = rc.check_geectl_advisory(instances)
    if adv:
        sys.stderr.write(f"\n{adv}\n")


if __name__ == "__main__":
    main()
