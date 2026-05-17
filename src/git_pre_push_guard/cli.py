"""CLI entry point for git-pre-push-guard."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .detectors import ALL_DETECTORS, run_all
from .hook import run as run_hook, run_range as run_hook_range
from .installer import DEFAULT_HOOKS_DIR, install, uninstall


def _cmd_hook(_args: argparse.Namespace) -> int:
    return run_hook()


def _cmd_scan_range(args: argparse.Namespace) -> int:
    return run_hook_range(args.base, args.head)


def _cmd_install(args: argparse.Namespace) -> int:
    path = install(Path(args.hooks_dir), global_=not args.local)
    scope = "local repo" if args.local else "global"
    print(f"Installed {scope} pre-push hook at {path}")
    print(f"  core.hooksPath -> {path.parent}")
    print("Test it with:  git-pre-push-guard scan <file>")
    return 0


def _cmd_uninstall(args: argparse.Namespace) -> int:
    uninstall(global_=not args.local)
    print("Uninstalled.")
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    """Ad-hoc scan of files on disk — useful for testing detectors."""
    total = 0
    for fname in args.paths:
        p = Path(fname)
        if not p.is_file():
            print(f"skip (not a file): {fname}", file=sys.stderr)
            continue
        blob = p.read_bytes()
        findings = run_all(str(p), blob)
        for f in findings:
            print(f)
            total += 1
    if total:
        print(f"\n{total} finding(s).", file=sys.stderr)
        return 1
    print("clean.", file=sys.stderr)
    return 0


def _cmd_list_detectors(_args: argparse.Namespace) -> int:
    for d in ALL_DETECTORS:
        print(d.name)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="git-pre-push-guard",
        description="Block git pushes containing junk, secrets, oversized blobs, "
                    "or Shai-Hulud-family supply-chain worm IOCs.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_hook = sub.add_parser("hook", help="Run the pre-push hook (called by git).")
    p_hook.set_defaults(func=_cmd_hook)

    p_install = sub.add_parser("install", help="Install the hook into git's hooksPath.")
    p_install.add_argument("--hooks-dir", default=str(DEFAULT_HOOKS_DIR),
                           help=f"Directory to write the hook into (default: {DEFAULT_HOOKS_DIR}).")
    p_install.add_argument("--local", action="store_true",
                           help="Install for the current repo only (writes .git/hooks/pre-push).")
    p_install.set_defaults(func=_cmd_install)

    p_uninstall = sub.add_parser("uninstall", help="Remove the hook and unset core.hooksPath.")
    p_uninstall.add_argument("--local", action="store_true")
    p_uninstall.set_defaults(func=_cmd_uninstall)

    p_scan = sub.add_parser("scan", help="Scan one or more files (for testing).")
    p_scan.add_argument("paths", nargs="+")
    p_scan.set_defaults(func=_cmd_scan)

    p_list = sub.add_parser("detectors", help="List enabled detectors.")
    p_list.set_defaults(func=_cmd_list_detectors)

    p_range = sub.add_parser(
        "scan-range",
        help="Scan commits in BASE..HEAD (use in CI on pull requests).",
    )
    p_range.add_argument("--base", required=True, help="Base ref or SHA (e.g. origin/main).")
    p_range.add_argument("--head", required=True, help="Head ref or SHA (the PR tip).")
    p_range.set_defaults(func=_cmd_scan_range)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
