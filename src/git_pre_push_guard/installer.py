"""Install / uninstall the pre-push hook.

Strategy: write a small shell shim into a shared hooks directory and point
git's `core.hooksPath` at it. The shim execs `git-pre-push-guard hook`, which
keeps the actual logic upgradable via `pipx upgrade` without touching .git/.
"""
from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

DEFAULT_HOOKS_DIR = Path.home() / ".config" / "git-pre-push-guard" / "hooks"

SHIM = """#!/usr/bin/env sh
# Installed by git-pre-push-guard. Do not edit.
# Note: `hook` reads push refs from stdin and takes no positional args, so we
# deliberately drop the <remote> <url> argv that git passes to pre-push.
exec git-pre-push-guard hook
"""


def _git_config(key: str, value: str | None = None, *, global_: bool = True, unset: bool = False) -> str:
    args = ["git", "config"]
    if global_:
        args.append("--global")
    if unset:
        args += ["--unset", key]
    elif value is None:
        args += ["--get", key]
    else:
        args += [key, value]
    res = subprocess.run(args, capture_output=True, text=True, check=False)
    return res.stdout.strip()


def _write_shim(hook_path: Path) -> None:
    hook_path.parent.mkdir(parents=True, exist_ok=True)
    hook_path.write_text(SHIM)
    hook_path.chmod(hook_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def install(hooks_dir: Path = DEFAULT_HOOKS_DIR, *, global_: bool = True) -> Path:
    if shutil.which("git-pre-push-guard") is None:
        raise RuntimeError(
            "git-pre-push-guard is not on PATH. Install it first "
            "(e.g. `pipx install git-pre-push-guard`)."
        )

    if not global_:
        # Local install: write straight into the current repo's .git/hooks dir
        # and leave core.hooksPath alone.
        git_dir = subprocess.run(
            ["git", "rev-parse", "--git-path", "hooks"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        hook_path = Path(git_dir) / "pre-push"
        _write_shim(hook_path)
        return hook_path

    hooks_dir = hooks_dir.expanduser().resolve()
    hook_path = hooks_dir / "pre-push"
    _write_shim(hook_path)

    existing = _git_config("core.hooksPath", global_=True)
    if existing and Path(existing).expanduser().resolve() != hooks_dir:
        print(
            f"warning: global core.hooksPath was already set to {existing!r}; "
            f"overwriting with {hooks_dir}"
        )
    _git_config("core.hooksPath", str(hooks_dir), global_=True)
    return hook_path


def uninstall(*, global_: bool = True) -> None:
    current = _git_config("core.hooksPath", global_=global_)
    if current:
        hook_path = Path(current).expanduser() / "pre-push"
        if hook_path.exists() and SHIM.splitlines()[1] in hook_path.read_text().splitlines():
            hook_path.unlink()
    _git_config("core.hooksPath", unset=True, global_=global_)
