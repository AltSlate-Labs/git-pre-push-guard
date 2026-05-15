# git-pre-push-guard

A small Python utility that installs a `pre-push` git hook on a developer
machine. It scans the commits being pushed and **blocks the push** if it finds:

- **Junk files** — `.DS_Store`, `Thumbs.db`, `__pycache__/`, `node_modules/`, …
- **Secrets** — AWS / GitHub / Slack / OpenAI / Anthropic / Stripe keys,
  PEM private keys, JWTs, committed `.env` files
- **Oversized blobs** — anything larger than 5 MB
- **Shai-Hulud-family supply-chain worm IOCs** — known malicious filenames,
  blob hashes, C2 strings and `package.json` install hooks from the
  Shai-Hulud / Mini Shai-Hulud / SANDWORM_MODE worms that hit npm and PyPI
  between Sep 2025 and May 2026

## Install

From GitHub (recommended):

```sh
pipx install git+https://github.com/AltSlate-Labs/git-pre-push-guard.git
git-pre-push-guard install
```

From a local checkout:

```sh
pipx install ./git-pre-push-guard
git-pre-push-guard install
```

That writes a tiny shim into `~/.config/git-pre-push-guard/hooks/pre-push` and
points `git config --global core.hooksPath` at it, so the hook runs in **every
repo** on the machine. Upgrades (`pipx upgrade git-pre-push-guard`) take effect
immediately — no need to reinstall the hook.

For a single repo only:

```sh
git-pre-push-guard install --local       # writes .git/hooks/pre-push
```

### Verify it's wired up

```sh
git config --global core.hooksPath        # should print the hooks dir
git-pre-push-guard --version
echo 'webhook.site/bb8ca5f6-4175-45d2-b042-fc9ebb8170b7' > /tmp/_canary.js
git-pre-push-guard scan /tmp/_canary.js   # should exit 1 with a finding
rm /tmp/_canary.js
```

## Bypass (when you really mean it)

```sh
GPPG_SKIP=1 git push ...
# or
git push --no-verify ...
```

## Uninstall

```sh
git-pre-push-guard uninstall              # global
git-pre-push-guard uninstall --local      # current repo
```

## Other commands

```sh
git-pre-push-guard scan path/to/file ...  # ad-hoc scan, useful for testing
git-pre-push-guard detectors              # list active detectors
git-pre-push-guard --version
```

## How it works

Git invokes `pre-push` with one stdin line per ref being pushed:

```
<local_ref> <local_sha> <remote_ref> <remote_sha>
```

For each ref the hook computes the new commits (`remote_sha..local_sha`, or
the commits unique to the new branch), enumerates every blob those commits
introduce via `git diff-tree`, reads each blob with `git cat-file blob`, and
runs all enabled detectors. Any finding causes a non-zero exit, which aborts
the push before anything reaches the remote.

The hook never modifies your repo and uses only the Python standard library.

## Shai-Hulud detection details

The `shai-hulud` detector flags:

- **Filenames** at any path: `bundle.js`, `processor.js`, `setup_bun.js`,
  `bun_environment.js`, `shai-hulud-workflow.yml`, `shai-hulud.yaml`
- **Blob SHA-256** matches against published IOC hashes
- **Strings**: the original `webhook.site/bb8ca5f6-…` C2 beacon, repo names
  like `Shai-Hulud Migration`, `trufflehog filesystem` invocations used by
  the worm to sweep credentials, `SANDWORM_MODE` markers, and exfil URLs
- **`package.json`** with `preinstall` / `postinstall` scripts that pipe
  `curl|sh`, run `node -e require('https://…')`, or `eval(Buffer.from(...))`
  — the dropper pattern used by Mini Shai-Hulud

The IOC list is intentionally inline and easy to extend: see
`src/git_pre_push_guard/detectors.py`.

## Development

```sh
git clone https://github.com/AltSlate-Labs/git-pre-push-guard.git
cd git-pre-push-guard
pip install -e .                          # editable install

# add a new detector by writing a function in detectors.py and appending
# a DetectorSpec to ALL_DETECTORS — it'll run on every blob the hook sees.

# quick smoke test
echo 'AKIAIOSFODNN7EXAMPLE' > /tmp/sample.txt
git-pre-push-guard scan /tmp/sample.txt   # exits 1 with finding
```

To extend Shai-Hulud coverage as new variants surface, append to
`SHAI_HULUD_FILE_BASENAMES`, `SHAI_HULUD_SHA256`, or `SHAI_HULUD_STRINGS`
in `detectors.py` and cut a new release.
