"""Pre-push hook entry point.

Git invokes the pre-push hook with arguments `<remote_name> <remote_url>` and
feeds lines on stdin of the form:

    <local_ref> <local_sha> <remote_ref> <remote_sha>

A zero SHA (40 zeroes) means "doesn't exist": local zero = ref deletion;
remote zero = brand new branch on the remote.

We diff each pushed ref against its remote tip (or the merge-base with any
known remote ref, for new branches) and scan every blob touched.

Exit 0 = allow push. Exit non-zero = block.

Bypass: set env var GPPG_SKIP=1, or run `git push --no-verify`.
"""
from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Iterable

from .detectors import run_all

ZERO_SHA = "0" * 40


def _git(*args: str, check: bool = True) -> str:
    res = subprocess.run(
        ["git", *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if check and res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr.strip()}")
    return res.stdout


def _git_bytes(*args: str) -> bytes:
    res = subprocess.run(["git", *args], capture_output=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr.decode(errors='replace')}")
    return res.stdout


def _commit_range(local_sha: str, remote_sha: str) -> list[str]:
    """Return the list of commit SHAs being pushed."""
    if local_sha == ZERO_SHA:
        return []  # branch deletion — nothing to scan

    if remote_sha != ZERO_SHA:
        rng = f"{remote_sha}..{local_sha}"
    else:
        # New branch: exclude commits already reachable from any other ref so we
        # don't re-scan the entire history of a freshly created branch.
        try:
            existing_refs = _git("for-each-ref", "--format=%(refname)", "refs/remotes/").splitlines()
        except RuntimeError:
            existing_refs = []
        rng_args = [local_sha, "--not", *existing_refs] if existing_refs else [local_sha]
        out = _git("rev-list", *rng_args, check=False).strip()
        return out.splitlines() if out else [local_sha]

    out = _git("rev-list", rng, check=False).strip()
    return out.splitlines() if out else []


def _changed_blobs(commits: list[str]) -> Iterable[tuple[str, str]]:
    """Yield (path, blob_sha) pairs introduced by the given commits."""
    seen: set[tuple[str, str]] = set()
    for sha in commits:
        # raw output: ":mode_src mode_dst sha_src sha_dst status\tpath"
        out = _git("diff-tree", "--no-commit-id", "--root", "-r", "-z", sha, check=False)
        if not out:
            continue
        parts = out.split("\0")
        i = 0
        while i < len(parts) - 1:
            meta = parts[i]
            path = parts[i + 1]
            i += 2
            if not meta.startswith(":"):
                continue
            try:
                _mode_src, _mode_dst, _sha_src, sha_dst, status = meta[1:].split()
            except ValueError:
                continue
            if status.startswith("D"):  # deletion
                continue
            if sha_dst == ZERO_SHA:
                continue
            key = (path, sha_dst)
            if key in seen:
                continue
            seen.add(key)
            yield path, sha_dst


def _read_blob(blob_sha: str, max_bytes: int = 16 * 1024 * 1024) -> bytes:
    data = _git_bytes("cat-file", "blob", blob_sha)
    return data[:max_bytes]


def _scan_commits(commits: list[str]) -> tuple[list[str], int]:
    """Scan every blob introduced by the given commits; return (findings, blobs_scanned)."""
    findings: list[str] = []
    scanned_blobs = 0
    for path, blob_sha in _changed_blobs(commits):
        try:
            blob = _read_blob(blob_sha)
        except RuntimeError:
            continue
        scanned_blobs += 1
        findings.extend(run_all(path, blob))
    return findings, scanned_blobs


def _report(findings: list[str], scanned_blobs: int, *, mode: str) -> int:
    if findings:
        sys.stderr.write("\n")
        sys.stderr.write(f"git-pre-push-guard: BLOCKED — {mode} refused.\n")
        sys.stderr.write(f"  Scanned {scanned_blobs} blob(s); found {len(findings)} issue(s):\n\n")
        for f in findings:
            sys.stderr.write(f"  - {f}\n")
        if mode == "push":
            sys.stderr.write(
                "\nIf you are certain this is safe, bypass with:\n"
                "  GPPG_SKIP=1 git push ...\n"
                "or:\n"
                "  git push --no-verify ...\n\n"
            )
        else:
            sys.stderr.write("\n")
        return 1
    if scanned_blobs:
        print(f"git-pre-push-guard: ok ({scanned_blobs} blob(s) scanned)", file=sys.stderr)
    return 0


def run_range(base: str, head: str) -> int:
    """Scan commits in base..head. Used by CI on pull requests."""
    if os.environ.get("GPPG_SKIP") == "1":
        print("git-pre-push-guard: skipped (GPPG_SKIP=1)", file=sys.stderr)
        return 0
    try:
        out = _git("rev-list", f"{base}..{head}", check=False).strip()
    except RuntimeError as e:
        print(f"git-pre-push-guard: {e}", file=sys.stderr)
        return 1
    commits = out.splitlines() if out else []
    if not commits:
        print(f"git-pre-push-guard: no commits in {base}..{head}", file=sys.stderr)
        return 0
    findings, scanned_blobs = _scan_commits(commits)
    return _report(findings, scanned_blobs, mode="pull request")


def run() -> int:
    if os.environ.get("GPPG_SKIP") == "1":
        print("git-pre-push-guard: skipped (GPPG_SKIP=1)", file=sys.stderr)
        return 0

    findings: list[str] = []
    scanned_blobs = 0

    for line in sys.stdin:
        parts = line.strip().split()
        if len(parts) != 4:
            continue
        _local_ref, local_sha, _remote_ref, remote_sha = parts

        try:
            commits = _commit_range(local_sha, remote_sha)
        except RuntimeError as e:
            print(f"git-pre-push-guard: {e}", file=sys.stderr)
            return 1

        if not commits:
            continue

        f, b = _scan_commits(commits)
        findings.extend(f)
        scanned_blobs += b

    return _report(findings, scanned_blobs, mode="push")
