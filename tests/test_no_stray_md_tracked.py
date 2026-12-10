"""CLAUDE.md rule 1: every .md file in this repo is local-only, CLAUDE.md
is the only exception. Round 12 Z0: this rule was broken once by inertia
-- 17 .md files sat tracked on a public remote carrying 48 private-IP
mentions. The pre-commit hook that used to be the only enforcement lives
in .git/hooks/, which git does not clone -- a fresh checkout has no
guard at all. This test does, since it travels with the repo."""

import subprocess


def test_only_claude_md_is_tracked():
    result = subprocess.run(
        ["git", "ls-files", "*.md"],
        capture_output=True, text=True, check=True,
    )
    tracked = [line for line in result.stdout.splitlines() if line.strip()]
    assert tracked == ["CLAUDE.md"], (
        f"rule 1 violation: tracked .md file(s) other than CLAUDE.md: {tracked}"
    )
