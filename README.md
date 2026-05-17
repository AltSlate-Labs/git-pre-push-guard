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
- **PolinRider IOCs** — DPRK / Lazarus "Contagious Interview" supply-chain
  cluster: TRON-blockchain dead-drop C2, Beavertail / InvisibleFerret
  markers, the "payload appended after a legit JSON config" dropper trick,
  and known compromised package@version pairs
- **Glassworm IOCs** — JavaScript loaders disguised as fonts / images /
  binary assets (e.g. a `.woff2` whose bytes are obfuscated JS) plus the
  hidden VS Code task that auto-runs them on `folderOpen`
- **EtherHiding / TronTraitor IOCs** — obfuscated JS payload appended to a
  legitimate `.js` / `.ts` config file (vite, webpack, next, …) after
  hundreds of inline spaces, that reassigns `global['require']` and
  fetches stage-2 code from a public blockchain RPC endpoint
  (TRON / Aptos / Ethereum / Solana) as a dead-drop C2

## Install

From GitHub with **pipx** (recommended):

```sh
pipx install git+https://github.com/AltSlate-Labs/git-pre-push-guard.git
git-pre-push-guard install
```

Or with **uv**:

```sh
uv tool install git+https://github.com/AltSlate-Labs/git-pre-push-guard.git
git-pre-push-guard install
```

From a local checkout (either tool):

```sh
pipx install ./git-pre-push-guard          # or:  uv tool install ./git-pre-push-guard
git-pre-push-guard install
```

Upgrade later with `pipx upgrade git-pre-push-guard` or
`uv tool upgrade git-pre-push-guard`.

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
git-pre-push-guard scan path/to/file ...                # ad-hoc scan, useful for testing
git-pre-push-guard scan-range --base BASE --head HEAD   # scan commits in a range (used in CI)
git-pre-push-guard detectors                            # list active detectors
git-pre-push-guard --version
```

## GitHub Actions (PR check)

The same scanner can run as a required PR check. Add the reusable composite
action to a workflow in your repo — it picks up the PR's base/head refs
automatically:

```yaml
# .github/workflows/pr-guard.yml
name: pr-guard
on:
  pull_request:
    branches: [main, develop]

jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: AltSlate-Labs/git-pre-push-guard@main
```

Pin `@main` to a release tag (e.g. `@v0.3.1`) once you want a stable surface.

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

## PolinRider detection details

The `polin-rider` detector targets the DPRK-linked "Contagious Interview"
supply-chain cluster (active through 2026, ~1,900 GitHub repos / ~1,000
owners compromised per public reporting). It flags:

- **TRON dead-drop C2** — calls to `api.trongrid.io`, `tronscan.org/api/...transaction...`,
  RPC names like `getTransactionInfoByAccountAddress`, and TRON base58
  mainnet addresses (`T...`) appearing alongside `eval` / `Function` /
  `child_process` / dynamic `require()`
- **Beavertail / InvisibleFerret** second-stage strings, browser cookie
  sweep paths (`Login Data`, `Cookies.db`, Chrome profile dirs,
  `moz_cookies`), and the published exfil filenames (`mlip.js`, `client.js`,
  `p.zi[pf]`)
- **Appended-payload heuristic** — for `package.json`, `package-lock.json`,
  `tsconfig.json`, `babel.config.json`, `.eslintrc.json`, `manifest.json`,
  `app.json`, `components.json`: parse the file as JSON; if there is
  trailing non-whitespace content after the JSON document, flag it. That's
  the signature PolinRider trick (legit config followed by hidden JS).
- **Known compromised package@version** strings inside lockfiles
- **Obfuscator fingerprints** — explicit `PolinRider` / `BeaverTail` /
  `InvisibleFerret` markers from the public IOC dossiers

Sources: [OpenSourceMalware/PolinRider dossier](https://github.com/OpenSourceMalware/PolinRider),
[Apache Superset issue #39299](https://github.com/apache/superset/issues/39299),
[Polinrider + Glassworm post-mortem (Nocturnalknight)](https://nocturnalknight.co/the-polinrider-and-glassworm-supply-chain-offensive-a-forensic-post-mortem/).

## Glassworm detection details

Glassworm hides its loader inside a binary asset file (a "font", an image,
a `.wasm`, etc.) and triggers it via a hidden VS Code task that auto-runs
on `folderOpen`. The `glassworm` detector flags:

- **Disguised assets** — a file whose extension is `.woff`, `.woff2`,
  `.ttf`, `.otf`, `.png`, `.jpg`, `.gif`, `.webp`, `.ico`, `.wasm`, etc.
  whose bytes are not the expected magic bytes for that format and which
  look like JavaScript (mostly ASCII, contains `require` / `eval` /
  `child_process` / `process.env` / `Buffer.from` / etc.). Leading
  whitespace padding (a Glassworm signature) is stripped before checking.
- **`.vscode/tasks.json`** that runs `node` against any file in
  `public/fonts/`, `assets/`, `static/`, `images/`, `img/`, `fonts/` —
  the loader-trigger pattern
- **`.vscode/tasks.json`** that defines a task with both
  `"runOn": "folderOpen"` and `"hide": true` — silent auto-execution at
  project open
- **`.vscode/settings.json`** with `"task.allowAutomaticTasks": true` —
  the setting Glassworm needs so VS Code doesn't ask before running

Sources: [Glassworm Returns — aikido.dev (Mar 2026)](https://www.aikido.dev/blog/glassworm-returns-unicode-attack-github-npm-vscode),
[Glassworm Hides Malware in Invisible Unicode — winbuzzer (Mar 2026)](https://winbuzzer.com/2026/03/16/glassworm-invisible-unicode-supply-chain-attack-github-npm-vscode-xcxwbn/).

## EtherHiding / TronTraitor detection details

Same blockchain-dead-drop family as PolinRider, but the payload is appended
to a JS/TS source file (not a JSON config). The legit code is followed by a
long whitespace run — hundreds of spaces on one physical line so the payload
scrolls off-screen in most editors — then an obfuscated loader takes over.
The loader builds a payload string via a permutation deobfuscator, eval's it
via `Function(...)(...)`, fetches stage-2 code from a public blockchain RPC,
and spawns a detached child process to keep the C2 loop alive.

The `etherhiding` detector fires on:

- A `.js` / `.mjs` / `.cjs` / `.ts` / `.tsx` / `.jsx` file whose contents
  include a run of 200+ consecutive inline spaces with code on both sides
  (the hide-the-payload-on-one-line trick).
- `global['require']=require` or `global['module']=module` reassignment.
- A `child_process.spawn(..., { detached: true, stdio: 'ignore', ... })`
  call — used to keep the loader running after the build process exits.
- Cleartext references to public blockchain RPCs used as dead-drop C2:
  `fullnode.mainnet.aptoslabs.com`, `*.infura.io`, `cloudflare-eth.com`,
  `api.mainnet-beta.solana.com`. TRON endpoints are covered by the
  PolinRider detector.
- The permutation-deobfuscator fingerprint: `String.fromCharCode(127)`
  appearing in the same blob as 3+ chained `.split(...).join(...)` calls
  — that combination is unique to this obfuscator family.

Caught in production (May 2026) in a `vite.config.js` payload that hung
every CI build for ~15 minutes by spawning detached `node` C2 processes.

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
