#!/usr/bin/env python3
"""Fail when a commit carries a name or an address that does not belong in this public repository.

  check-commit-identity.py [REV]    # check every commit reachable from REV (default: HEAD)

This repository is public, and so is its whole history: a commit shows the name and the address of
its author and its committer for ever, also after a later commit. GitHub keeps the old commit in
refs/pull/* after a force push, so a wrong identity cannot be taken out of a merged history without
a new repository. So CI checks EVERY commit, not only the new ones, before the merge.

A commit passes when its author, its committer and each "...-by: Name <address>" trailer in its
message is one of the pairs below. The pair counts, not the address alone: a wrong name with a
right address still names the wrong person. When the check fails, do not add a person here to
make it green: set user.name and user.email for this repository, then run
"git commit --amend --reset-author" on your own branch (for more commits: git rebase -x with it).

Exit: 0 all commits pass, 1 a commit does not, 2 no verdict (no such revision, a shallow clone).
"""

import re
import subprocess
import sys

OWNER = "John Turric"
PEOPLE = {
    (OWNER, "john@telimatic.com"),
    (OWNER, "285459080+johnturric@users.noreply.github.com"),  # his edits on github.com
}
# The App that opens and merges our PRs, telimatic-workbench, by its bot's numeric GitHub user id
# (gh api 'users/telimatic-workbench[bot]' --jq .id). GitHub writes a bot's commits as
# "<slug>[bot] <id>+<slug>[bot]@users.noreply.github.com". An App rename changes the slug and keeps
# the id, so the pair passes when its id is this one and its name and address carry the same
# slug: a rename does not stop the App's commits, and another App's id does not pass
# (bot-identity review b119, 2026-12-17).
BOT_ID = 368432519
BOT_PAIR = re.compile(rf"([a-z0-9][a-z0-9-]*\[bot\])\x00{BOT_ID}\+\1@users\.noreply\.github\.com")


def listed(pair):
    """One of PEOPLE, or the App's bot by its id."""
    return pair in PEOPLE or BOT_PAIR.fullmatch("\x00".join(pair)) is not None
# GitHub commits a web merge itself. It is never the author.
COMMITTERS = PEOPLE | {("GitHub", "noreply@github.com")}
TRAILER = re.compile(r"^[ \t]*[\w-]+-by:[ \t]*(.*?)[ \t]*<([^<>]*)>", re.I | re.M)


def problems(author, committer, message):
    """What is wrong with one commit. The wrong value itself is not printed: the log is public."""
    found = []
    if not listed(author):
        found.append("author")
    if not (listed(committer) or committer in COMMITTERS):
        found.append("committer")
    if any(not listed(pair) for pair in TRAILER.findall(message)):
        found.append("a -by: trailer")
    return found


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True, errors="replace")


def main(argv):
    if len(argv) > 1 or (argv and argv[0].startswith("-")):
        print(__doc__)
        return 2
    rev = argv[0] if argv else "HEAD"
    shallow = git("rev-parse", "--is-shallow-repository")
    if shallow.stdout.strip() != "false":
        print("::error::no verdict: this is a shallow clone or no repository (want fetch-depth: 0)")
        return 2
    log = git("log", "-z", "--format=%H%n%an%n%ae%n%cn%n%ce%n%B", "--end-of-options", rev)
    if log.returncode != 0 or not log.stdout:
        print(f"::error::no verdict: git log {rev} exited {log.returncode}: {log.stderr.strip()}")
        return 2
    commits = [record.split("\n", 5) for record in log.stdout.split("\0") if record]
    bad = 0
    for sha, name, mail, cname, cmail, message in commits:
        found = problems((name, mail), (cname, cmail), message)
        if found:
            bad += 1
            print(f"::error::commit {sha[:12]}: {', '.join(found)} is not on the list of this repository")
    if bad:
        print(f"{bad} of {len(commits)} commits carry a wrong identity. See tools/check-commit-identity.py.")
        return 1
    print(f"OK: {len(commits)} commits, each with a listed author, committer and trailers.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
