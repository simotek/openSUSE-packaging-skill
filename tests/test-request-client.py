#!/usr/bin/env python3
"""Unit tests for _request_client.py shared module."""

import os
import subprocess
import sys
import unittest
from unittest.mock import patch

# Add scripts directory to sys.path
HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS_DIR = os.path.join(HERE, "..", "skills", "opensuse-packaging", "scripts")
sys.path.insert(0, SCRIPTS_DIR)

import _request_client as rc  # noqa: E402


class TestRequestClientUrls(unittest.TestCase):
    def test_obs_request_url(self):
        self.assertEqual(
            rc.obs_request_url(12345),
            "https://build.opensuse.org/request/show/12345",
        )
        self.assertEqual(
            rc.obs_request_url("999"),
            "https://build.opensuse.org/request/show/999",
        )

    def test_ibs_request_url(self):
        self.assertEqual(
            rc.ibs_request_url(198614),
            "https://build.suse.de/request/show/198614",
        )

    def test_gitea_pr_url(self):
        self.assertEqual(
            rc.gitea_pr_url("erlang/erlang", 3, "opensuse"),
            "https://src.opensuse.org/erlang/erlang/pulls/3",
        )
        self.assertEqual(
            rc.gitea_pr_url("pool/erlang", 20, "suse"),
            "https://src.suse.de/pool/erlang/pulls/20",
        )

    def test_request_url(self):
        self.assertEqual(
            rc.request_url("SR", "obs", 100),
            "https://build.opensuse.org/request/show/100",
        )
        self.assertEqual(
            rc.request_url("SR", "ibs", 200),
            "https://build.suse.de/request/show/200",
        )
        self.assertEqual(
            rc.request_url("PR", "opensuse", 10, repo="erlang/_ObsPrj"),
            "https://src.opensuse.org/erlang/_ObsPrj/pulls/10",
        )
        self.assertEqual(
            rc.request_url("PR", "suse", 20, repo="pool/erlang"),
            "https://src.suse.de/pool/erlang/pulls/20",
        )

    def test_format_link(self):
        self.assertEqual(rc.format_link(123, "https://example.com"), "[123](https://example.com)")
        self.assertEqual(rc.format_link(123, None), "123")
        self.assertEqual(rc.format_link("foo", ""), "foo")


class TestRequestClientHelpers(unittest.TestCase):
    def test_clip(self):
        self.assertEqual(rc.clip("hello", 10), "hello")
        self.assertEqual(rc.clip("hello world", 6), "hello…")

    def test_clean_summary(self):
        # Ignore changelog dates
        body = "- Mon Dec 16 09:00:00 UTC 2026 - user@example.com\n- Real commit message\n"
        self.assertEqual(rc.clean_summary(body), "Real commit message")

        # Ignore bot boilerplate
        body2 = "Forwarded pull request: https://src.opensuse.org/...\nActual fix"
        self.assertEqual(rc.clean_summary(body2), "Actual fix")

        # Action dict add_role
        act = {"type": "add_role", "person": {"name": "testuser", "role": "maintainer"}}
        self.assertEqual(rc.clean_summary("", action=act), "Add maintainer role for testuser")

        # Action dict delete
        act_del = {"type": "delete"}
        self.assertEqual(rc.clean_summary("", action=act_del), "Delete request")


class TestRequestClientAuthAndPreflight(unittest.TestCase):
    @patch("_request_client.run_cmd")
    def test_check_osc_auth_success(self, mock_run):
        mock_run.return_value = subprocess.CompletedProcess(
            ["osc"], 0, 'simotek: "Simon Lees" <simonf.lees@suse.com>\n', ""
        )
        ok, user = rc.check_osc_auth("https://api.opensuse.org", "simotek")
        self.assertTrue(ok)
        self.assertEqual(user, "simotek")

    @patch("_request_client.run_cmd")
    def test_check_osc_auth_failure(self, mock_run):
        mock_run.return_value = subprocess.CompletedProcess(
            ["osc"], 1, "", "No user configured for apiurl https://bad.url\n"
        )
        ok, err = rc.check_osc_auth("https://bad.url")
        self.assertFalse(ok)
        self.assertIn("No user configured", err)

    @patch("_request_client.run_cmd")
    def test_check_git_obs_auth(self, mock_run):
        output = """Name                 : suse
URL                  : https://src.suse.de
User                 : simotek

Name                 : opensuse
URL                  : https://src.opensuse.org
User                 : simotek
"""
        mock_run.return_value = subprocess.CompletedProcess(
            ["git-obs"], 0, output, ""
        )
        logins = rc.check_git_obs_auth()
        self.assertTrue(logins["opensuse"][0])
        self.assertEqual(logins["opensuse"][1], "simotek")
        self.assertTrue(logins["suse"][0])
        self.assertEqual(logins["suse"][1], "simotek")

    @patch("_request_client.check_osc_auth")
    @patch("_request_client.check_git_obs_auth")
    def test_preflight_check_missing_osc_aborts(self, mock_git, mock_osc):
        mock_osc.return_value = (False, "unauthenticated")
        mock_git.return_value = {
            "opensuse": (True, "simotek"),
            "suse": (True, "simotek"),
        }
        with self.assertRaises(SystemExit) as cm:
            rc.preflight_check(["obs"])
        self.assertEqual(cm.exception.code, 2)

    @patch("_request_client.run_cmd")
    def test_check_geectl_advisory(self, mock_run):
        cfg = {
            "obs_auth": {"status": "not_configured"},
            "gitea_auth": {"status": "not_configured"},
            "instances": {},
        }
        import json
        mock_run.return_value = subprocess.CompletedProcess(
            ["geectl"], 0, json.dumps(cfg), ""
        )
        msg = rc.check_geectl_advisory(["all"])
        self.assertIsNotNone(msg)
        self.assertIn("geectl is unconfigured for OBS", msg)


if __name__ == "__main__":
    unittest.main()
