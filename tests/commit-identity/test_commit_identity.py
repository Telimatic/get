#!/usr/bin/env python3
"""Tests of tools/check-commit-identity.py, on real repositories in temporary directories.

Run: python3 -m unittest discover -s tests/commit-identity -v   (CI runs it; no network)
"""

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

TOOL = pathlib.Path(__file__).resolve().parents[2] / "tools" / "check-commit-identity.py"
JOHN = ("John Turric", "john@telimatic.com")
BOT = ("telimatic-workbench[bot]", "368432519+telimatic-workbench[bot]@users.noreply.github.com")
GITHUB = ("GitHub", "noreply@github.com")
OTHER = ("Pat Example", "pat@example.com")


class CommitIdentity(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = pathlib.Path(tmp.name)
        self.repo = self.home / "repo"
        self.env = {"PATH": os.environ["PATH"], "HOME": tmp.name, "GIT_CONFIG_NOSYSTEM": "1"}
        subprocess.run(["git", "init", "-q", "-b", "main", self.repo], check=True, env=self.env)

    def commit(self, author=JOHN, committer=JOHN, message="a change"):
        who = {"GIT_AUTHOR_NAME": author[0], "GIT_AUTHOR_EMAIL": author[1],
               "GIT_COMMITTER_NAME": committer[0], "GIT_COMMITTER_EMAIL": committer[1]}
        subprocess.run(["git", "commit", "-q", "--allow-empty", "-m", message],
                       cwd=self.repo, check=True, env=self.env | who)

    def check(self, *args, cwd=None):
        done = subprocess.run([sys.executable, "-I", TOOL, *args], cwd=cwd or self.repo,
                              env=self.env, capture_output=True, text=True)
        self.assertEqual(done.stderr, "")
        return done.returncode, done.stdout

    def test_the_owner_and_an_app_merge_pass(self):
        self.commit()
        self.commit(BOT, GITHUB, "merged (#7)\n\nCo-authored-by: John Turric <john@telimatic.com>")
        code, out = self.check()
        self.assertEqual(code, 0, out)
        self.assertIn("2 commits", out)

    def test_each_place_a_name_can_stand_fails(self):
        cases = {
            "author": dict(author=OTHER),
            "committer": dict(committer=OTHER),
            "a -by: trailer": dict(message="x\n\nCo-authored-by: Pat Example <pat@example.com>"),
        }
        for place, commit in cases.items():
            with self.subTest(place):
                self.commit(**commit)
                code, out = self.check()
                self.assertEqual(code, 1, out)
                self.assertIn(f": {place} is not", out)
                self.assertNotIn("pat@example.com", out.lower())
                subprocess.run(["git", "update-ref", "-d", "HEAD"], cwd=self.repo, check=True, env=self.env)

    def test_the_app_is_its_id_not_its_name(self):
        # Bot-identity review b119: after an App rename GitHub writes the new slug with the same id.
        renamed = ("renamed-app[bot]", "368432519+renamed-app[bot]@users.noreply.github.com")
        self.commit(renamed, renamed, "x\n\nCo-authored-by: renamed-app[bot] <" + renamed[1] + ">")
        code, out = self.check()
        self.assertEqual(code, 0, out)

    def test_another_id_or_a_mixed_slug_fails(self):
        cases = {
            "another App's id under our App's name": (
                "telimatic-workbench[bot]", "1+telimatic-workbench[bot]@users.noreply.github.com"),
            "our id with a slug in the address that is not the name": (
                "telimatic-workbench[bot]", "368432519+someone-else[bot]@users.noreply.github.com"),
            "our id with a name that is no bot": (
                "Pat Example", "368432519+Pat Example@users.noreply.github.com"),
        }
        for name, pair in cases.items():
            with self.subTest(name):
                self.commit(author=pair)
                code, out = self.check()
                self.assertEqual(code, 1, out)
                subprocess.run(["git", "update-ref", "-d", "HEAD"], cwd=self.repo, check=True, env=self.env)

    def test_a_wrong_name_with_the_right_address_fails(self):
        self.commit(author=(OTHER[0], JOHN[1]))
        self.assertEqual(self.check()[0], 1)

    def test_github_as_the_author_fails(self):
        self.commit(author=GITHUB)
        self.assertEqual(self.check()[0], 1)

    def test_an_old_commit_under_good_ones_fails(self):
        self.commit(author=OTHER)
        self.commit()
        code, out = self.check("main")
        self.assertEqual(code, 1)
        self.assertIn("1 of 2 commits", out)

    def test_no_verdict_is_not_a_pass(self):
        self.assertEqual(self.check()[0], 2)  # no commit yet
        self.commit()
        self.commit()
        self.assertEqual(self.check("no-such-rev")[0], 2)
        shallow = self.home / "shallow"
        subprocess.run(["git", "clone", "-q", "--depth", "1", self.repo.as_uri(), shallow],
                       check=True, env=self.env)
        self.assertEqual(self.check(cwd=shallow)[0], 2)


if __name__ == "__main__":
    unittest.main()
