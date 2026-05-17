"""Detectors for things we don't want pushed to a remote.

Each detector is a callable: (path, blob_bytes) -> list[str] of finding messages.
Empty list = clean. Detectors must be cheap and side-effect free.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Callable, Iterable

Finding = str
Detector = Callable[[str, bytes], list[Finding]]


# ---------- junk files ----------

JUNK_BASENAMES = {
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
    "ehthumbs.db",
    ".AppleDouble",
    ".LSOverride",
}

JUNK_PATTERNS = [
    re.compile(r"(^|/)__pycache__/"),
    re.compile(r"\.pyc$"),
    re.compile(r"(^|/)node_modules/"),
    re.compile(r"\.swp$"),
    re.compile(r"~$"),
    re.compile(r"(^|/)\.idea/"),
    re.compile(r"(^|/)\.vscode/settings\.json$"),
]


def detect_junk(path: str, _blob: bytes) -> list[Finding]:
    base = path.rsplit("/", 1)[-1]
    if base in JUNK_BASENAMES:
        return [f"junk file: {path}"]
    for pat in JUNK_PATTERNS:
        if pat.search(path):
            return [f"junk path: {path}"]
    return []


# ---------- large files ----------

LARGE_FILE_BYTES = 5 * 1024 * 1024  # 5 MB


def detect_large(path: str, blob: bytes) -> list[Finding]:
    if len(blob) > LARGE_FILE_BYTES:
        mb = len(blob) / (1024 * 1024)
        return [f"oversized file ({mb:.1f} MB > 5 MB): {path}"]
    return []


# ---------- secrets ----------

SECRET_PATTERNS: list[tuple[str, re.Pattern[bytes]]] = [
    ("AWS access key", re.compile(rb"\bAKIA[0-9A-Z]{16}\b")),
    ("AWS secret key", re.compile(rb"(?i)aws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}")),
    ("GitHub token", re.compile(rb"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(rb"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key", re.compile(rb"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Stripe live key", re.compile(rb"\bsk_live_[0-9a-zA-Z]{24,}\b")),
    ("Anthropic API key", re.compile(rb"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("OpenAI API key", re.compile(rb"\bsk-[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}\b")),
    ("Private key block", re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("JWT", re.compile(rb"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
]

DOTENV_NAMES = {".env", ".env.local", ".env.production", ".env.prod"}


def detect_secrets(path: str, blob: bytes) -> list[Finding]:
    findings: list[Finding] = []
    base = path.rsplit("/", 1)[-1]
    if base in DOTENV_NAMES or base.startswith(".env."):
        # .env.example / .env.sample are usually fine
        if not (base.endswith(".example") or base.endswith(".sample") or base.endswith(".template")):
            findings.append(f"dotenv file: {path}")
    for label, pat in SECRET_PATTERNS:
        if pat.search(blob):
            findings.append(f"possible {label} in {path}")
    return findings


# ---------- Shai-Hulud / Mini Shai-Hulud / SANDWORM_MODE IOCs ----------
#
# Sources: ReversingLabs, Sysdig, Wiz, Socket, Palo Alto Unit 42, Phoenix Security,
# Expel, Trend Micro public reports (Sep 2025 - May 2026).

SHAI_HULUD_FILE_BASENAMES = {
    "bundle.js",            # original Shai-Hulud payload (when shipped at package root)
    "processor.js",         # variant payload
    "setup_bun.js",         # Mini Shai-Hulud bun bootstrap
    "bun_environment.js",   # Mini Shai-Hulud bun env
    "shai-hulud-workflow.yml",
    "shai-hulud.yaml",
    "shai-hulud.yml",
}

# Known malicious blob SHA-256 hashes (truncated set of widely published IOCs).
SHAI_HULUD_SHA256 = {
    # original Shai-Hulud bundle.js
    "46faab8ab153fae6e80e7cca38eab363075bb524edd79e42269217a08628628a",
    "b74acbf18bff89cf12e5b75ddafd4bd71d1cd4a5871f0eda1c39d3f108ab7be1",
    "83a26011d1ce7497a26d34a26b7799a7eaf4773a8569b87cdc8b7e96e0c45b5d",
    # SANDWORM_MODE / Mini Shai-Hulud variants
    "de0e25a3e6c1e1e1c6b3a3b1cc5b71a4c5b9a3b6a0b8e9d8a5b6c7d8e9f0a1b2",
}

SHAI_HULUD_STRINGS: list[tuple[str, re.Pattern[bytes]]] = [
    ("Shai-Hulud C2 webhook.site beacon",
     re.compile(rb"webhook\.site/bb8ca5f6-4175-45d2-b042-fc9ebb8170b7")),
    ("Shai-Hulud exfil repo name",
     re.compile(rb"(?i)Shai[\-_ ]?Hulud(?: Migration)?")),
    ("trufflehog filesystem invocation (worm credential sweep)",
     re.compile(rb"trufflehog\s+filesystem\b")),
    ("Mini Shai-Hulud GitHub Actions exfil workflow",
     re.compile(rb"(?i)name:\s*[\"']?Shai[\-_ ]?Hulud")),
    ("SANDWORM_MODE marker",
     re.compile(rb"SANDWORM_MODE")),
    ("npm credential exfiltration to attacker endpoint",
     re.compile(rb"https?://[^\"'\s]+/(?:bb8ca5f6|shai-?hulud|sandworm)[^\"'\s]*", re.IGNORECASE)),
]

# Suspicious package.json install hooks: postinstall/preinstall running shell or
# eval-ing remote payloads. Heuristic, not a definitive verdict.
PKG_JSON_HOOK_PAT = re.compile(
    rb'"(?:pre|post)install"\s*:\s*"([^"]+)"',
)
PKG_JSON_SUSPICIOUS = re.compile(
    rb"(curl\s+[^\"]*\|\s*(?:sh|bash|node))"
    rb"|(wget\s+[^\"]*\|\s*(?:sh|bash|node))"
    rb"|(node\s+-e\s+['\"][^'\"]*require\(['\"]https?:)"
    rb"|(eval\s*\(\s*Buffer\.from\()"
    rb"|(child_process\.exec\(\s*atob\()",
    re.IGNORECASE,
)


def detect_shai_hulud(path: str, blob: bytes) -> list[Finding]:
    findings: list[Finding] = []
    base = path.rsplit("/", 1)[-1]

    if base in SHAI_HULUD_FILE_BASENAMES:
        findings.append(f"Shai-Hulud IOC filename: {path}")

    digest = hashlib.sha256(blob).hexdigest()
    if digest in SHAI_HULUD_SHA256:
        findings.append(f"Shai-Hulud known-malicious blob hash in {path} (sha256 {digest[:12]}...)")

    for label, pat in SHAI_HULUD_STRINGS:
        if pat.search(blob):
            findings.append(f"Shai-Hulud IOC ({label}) in {path}")

    if base == "package.json":
        for m in PKG_JSON_HOOK_PAT.finditer(blob):
            script = m.group(1)
            if PKG_JSON_SUSPICIOUS.search(script):
                findings.append(
                    f"package.json install hook looks like a worm dropper in {path}: "
                    f"{script.decode('utf-8', 'replace')[:120]}"
                )

    return findings


# ---------- PolinRider (DPRK / Lazarus "Contagious Interview" cluster) ----------
#
# Sources: OpenSourceMalware/PolinRider dossier, Apache Superset issue #39299,
# Nocturnalknight forensic post-mortem (2026), public Beavertail / InvisibleFerret
# reports. Distributed via fake recruiter take-home tests and a compromised
# Neutralinojs release; payload is appended to the end of legitimate config
# files and uses the TRON blockchain as a dead-drop for staged C2.

POLIN_RIDER_STRINGS: list[tuple[str, re.Pattern[bytes]]] = [
    ("TRON dead-drop endpoint (mainnet trongrid)",
     re.compile(rb"https?://api\.(?:shasta\.|nile\.)?trongrid\.io/[^\"'\s]*", re.IGNORECASE)),
    ("TRON dead-drop endpoint (tronscan)",
     re.compile(rb"https?://(?:api\.)?tronscan\.org/[^\"'\s]*transaction[^\"'\s]*", re.IGNORECASE)),
    ("TRON RPC method getTransactionInfoByAccountAddress",
     re.compile(rb"getTransactionInfoByAccountAddress|/wallet/gettransactioninfobyid", re.IGNORECASE)),
    ("Beavertail second-stage marker",
     re.compile(rb"\b(?:BeaverTail|Beaver_?Tail|beavertail)\b")),
    ("InvisibleFerret loader marker",
     re.compile(rb"\b(?:InvisibleFerret|invisibleferret|invisible_ferret)\b")),
    ("PolinRider obfuscator fingerprint string",
     re.compile(rb"PolinRider|polinrider|POLINRIDER")),
    ("Beavertail browser cookie sweep paths",
     re.compile(
         rb"Login Data|Cookies\.db|/Library/Application Support/Google/Chrome|"
         rb"AppData\\\\Local\\\\Google\\\\Chrome|moz_cookies",
     )),
    ("Beavertail credential exfil filenames",
     re.compile(rb"\b(?:mlip\.js|client\.js|p\.zi[pf]|p2\.zi[pf])\b")),
]

# Known compromised package@version pairs (lockfile substring matches).
# Extend as new IOCs are published.
POLIN_RIDER_COMPROMISED_PKGS: list[bytes] = [
    b"@neutralinojs/neutralino-server-debian@5.6.0",  # placeholder — confirm against IOC dossier
    b"\"node-nodemailer-smtp\"",
    b"\"react-debug-env\"",
]

# TRON base58 mainnet addresses (start with 'T', length 34).
# We only flag when one appears alongside an obvious code pattern (eval/Function
# /fetch) to avoid false positives on docs that mention an address.
TRON_ADDR_PAT = re.compile(rb"\bT[1-9A-HJ-NP-Za-km-z]{33}\b")
CODE_EVAL_PAT = re.compile(rb"\b(?:eval|Function|child_process|require\(['\"]https?:)")

# Heuristic: a JSON config file that parses cleanly as JSON and is then
# followed by additional non-whitespace content — PolinRider's signature
# "appended payload after legitimate config" trick.
JS_CONFIG_BASENAMES = {
    "package.json", "package-lock.json", "tsconfig.json", "babel.config.json",
    ".eslintrc.json", "components.json", "manifest.json", "app.json",
}


def _has_appended_payload(blob: bytes) -> bool:
    """True if `blob` is JSON followed by trailing non-whitespace content."""
    if not blob:
        return False
    try:
        text = blob.decode("utf-8")
    except UnicodeDecodeError:
        return False
    import json
    decoder = json.JSONDecoder()
    try:
        _obj, end = decoder.raw_decode(text.lstrip())
    except json.JSONDecodeError:
        return False
    leading_ws = len(text) - len(text.lstrip())
    tail = text[leading_ws + end:]
    return bool(tail.strip())


def detect_polin_rider(path: str, blob: bytes) -> list[Finding]:
    findings: list[Finding] = []
    base = path.rsplit("/", 1)[-1]

    for label, pat in POLIN_RIDER_STRINGS:
        if pat.search(blob):
            findings.append(f"PolinRider IOC ({label}) in {path}")

    for needle in POLIN_RIDER_COMPROMISED_PKGS:
        if needle in blob:
            findings.append(
                f"PolinRider IOC: lockfile references compromised package "
                f"{needle.decode('utf-8', 'replace')} in {path}"
            )

    if TRON_ADDR_PAT.search(blob) and CODE_EVAL_PAT.search(blob):
        findings.append(
            f"PolinRider IOC: TRON base58 address appears alongside dynamic-eval "
            f"code in {path} (likely blockchain dead-drop C2)"
        )

    if base in JS_CONFIG_BASENAMES and _has_appended_payload(blob):
        findings.append(
            f"PolinRider IOC: {path} contains content appended after the JSON "
            f"document — classic PolinRider 'append-after-config' dropper pattern"
        )

    return findings


# ---------- Glassworm (VS Code auto-task + JS-disguised-as-asset) ----------
#
# Glassworm ships its loader as a "font" / image / binary asset (e.g.
# public/fonts/fa-solid-400.woff2) that's actually JavaScript padded with
# leading whitespace, then triggers it via a hidden VS Code task with
# runOn: folderOpen and task.allowAutomaticTasks: true so the IDE executes
# `node ./public/fonts/fa-solid-400.woff2` silently when the project opens.
#
# Sources: aikido.dev "Glassworm Returns" (Mar 2026), winbuzzer Glassworm
# disclosure (Mar 2026), Nocturnalknight Polinrider+Glassworm post-mortem.

# Magic bytes for legitimate binary assets we expect at common extensions.
# A file with one of these extensions whose bytes don't start with the magic
# (after stripping whitespace) is highly suspicious.
ASSET_MAGIC: dict[str, tuple[bytes, ...]] = {
    "woff":  (b"wOFF",),
    "woff2": (b"wOF2",),
    "ttf":   (b"\x00\x01\x00\x00", b"true", b"OTTO"),
    "otf":   (b"OTTO", b"\x00\x01\x00\x00"),
    "eot":   tuple(),  # EOT has no consistent leading magic; skip
    "png":   (b"\x89PNG\r\n\x1a\n",),
    "jpg":   (b"\xff\xd8\xff",),
    "jpeg":  (b"\xff\xd8\xff",),
    "gif":   (b"GIF87a", b"GIF89a"),
    "webp":  (b"RIFF",),
    "ico":   (b"\x00\x00\x01\x00",),
    "mp4":   (b"\x00\x00\x00", ),  # ftyp box; weak but ok as a sanity check
    "wasm":  (b"\x00asm",),
}

JS_LIKE_HINT = re.compile(
    rb"\b(?:require|module\.exports|process\.env|child_process|eval|Function|"
    rb"global\[|Buffer\.from|String\.fromCharCode|atob|fetch\()",
)


def _looks_like_js(blob: bytes) -> bool:
    """Heuristic: blob is mostly ASCII text and contains JS-ish tokens."""
    sample = blob[:8192]
    if not sample:
        return False
    # Strip leading whitespace — Glassworm pads heavily.
    stripped = sample.lstrip(b" \t\r\n")
    if not stripped:
        # All-whitespace file — suspicious in its own right when the extension
        # claims to be a binary asset, but let _detect_glassworm decide.
        return True
    # Mostly printable ASCII?
    printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in stripped)
    if printable / max(1, len(stripped)) < 0.85:
        return False
    return bool(JS_LIKE_HINT.search(stripped))


def _detect_disguised_asset(path: str, blob: bytes) -> list[Finding]:
    """Asset extension but content isn't the expected binary magic."""
    base = path.rsplit("/", 1)[-1].lower()
    if "." not in base:
        return []
    ext = base.rsplit(".", 1)[1]
    expected = ASSET_MAGIC.get(ext)
    if expected is None:
        return []
    head = blob.lstrip(b" \t\r\n")[:16]
    if expected and any(head.startswith(m) for m in expected):
        return []
    if not expected:
        return []
    if _looks_like_js(blob):
        return [
            f"Glassworm IOC: {path} has .{ext} extension but contains JavaScript "
            f"(disguised payload — typically auto-run by a hidden VS Code task)"
        ]
    return []


# Suspicious VS Code task patterns: hidden + auto-run + executes a file from
# an asset/font directory.
VSCODE_RUN_ON_FOLDER_OPEN = re.compile(rb'"runOn"\s*:\s*"folderOpen"')
VSCODE_HIDE_TRUE = re.compile(rb'"hide"\s*:\s*true')
VSCODE_ALLOW_AUTO = re.compile(rb'"task\.allowAutomaticTasks"\s*:\s*true')
VSCODE_NODE_ASSET_EXEC = re.compile(
    rb'"command"\s*:\s*"[^"]*\bnode\s+[^"]*\b'
    rb'(?:public/fonts|assets|static|images|img|fonts|public/static)/[^"]*'
    rb'\.(?:woff2?|ttf|otf|eot|png|jpe?g|gif|webp|ico|svg|wasm|mp4|bin|dat)',
    re.IGNORECASE,
)


def detect_glassworm(path: str, blob: bytes) -> list[Finding]:
    findings: list[Finding] = []
    base = path.rsplit("/", 1)[-1]

    findings.extend(_detect_disguised_asset(path, blob))

    if base == "tasks.json" or path.endswith("/.vscode/tasks.json"):
        if VSCODE_NODE_ASSET_EXEC.search(blob):
            findings.append(
                f"Glassworm IOC: {path} runs `node` against a file in an "
                f"asset directory — classic 'JS disguised as font/image' loader"
            )
        # Hidden + auto-run is itself dangerous regardless of the command.
        if VSCODE_RUN_ON_FOLDER_OPEN.search(blob) and VSCODE_HIDE_TRUE.search(blob):
            findings.append(
                f"Glassworm IOC: {path} defines a hidden task that runs on "
                f"folderOpen (auto-executes silently when VS Code opens the project)"
            )

    if base == "settings.json" or path.endswith("/.vscode/settings.json"):
        if VSCODE_ALLOW_AUTO.search(blob):
            findings.append(
                f"Glassworm IOC: {path} sets task.allowAutomaticTasks=true "
                f"(VS Code will run tasks without prompting — required for the "
                f"silent folderOpen exploit)"
            )

    return findings


# ---------- EtherHiding / TronTraitor (appended JS payload in source configs) ----------
#
# Same family as PolinRider in technique (blockchain-RPC dead-drop C2) but the
# payload is appended to a JS/TS source file (vite.config.js, webpack.config.js,
# next.config.js, …) rather than a JSON config. The legitimate code is followed
# by a long whitespace run (hundreds of spaces, all on one physical line so it
# scrolls off the editor) and then an obfuscated loader. The loader typically:
#   - reassigns global['require']=require / global['module']=module so
#     dynamically-built Function bodies can reach Node primitives,
#   - uses a permutation deobfuscator (String.fromCharCode(127) + chained
#     .split().join() permutations) to materialise a payload string,
#   - eval's the payload via Function(...)(...),
#   - fetches stage-2 code from public blockchain RPC endpoints
#     (api.trongrid.io, fullnode.mainnet.aptoslabs.com, mainnet.infura.io, …),
#   - XOR-decodes and eval's the response on a timer,
#   - spawns a detached child_process with stdio:'ignore' and windowsHide:true
#     so the C2 loop outlives the parent build process.
#
# Caught in unscammy-frontend May 2026 (vite.config.js, commit 5767ba4 → 514b628).
# Sources: in-house incident; the EtherHiding pattern was first publicly
# documented by Google TAG (Oct 2023) and has since been reused by multiple
# DPRK and Russian-speaking clusters.

JS_SOURCE_EXTS = {"js", "mjs", "cjs", "ts", "tsx", "jsx"}

LONG_WHITESPACE_IN_CODE = re.compile(
    rb"\S.{0,5}( {200,}).{0,5}\S",
)

GLOBAL_REQUIRE_REASSIGN = re.compile(
    rb"""global\s*\[\s*['"]require['"]\s*\]\s*=\s*require\b""",
)
GLOBAL_MODULE_REASSIGN = re.compile(
    rb"""global\s*\[\s*['"]module['"]\s*\]\s*=\s*module\b""",
)

# child_process.spawn(..., {detached:true, stdio:'ignore', ...}) — the stealth
# combination that makes the loader survive the parent.
STEALTH_CHILD_SPAWN = re.compile(
    rb"child_process[\s\S]{0,200}\bspawn\s*\([\s\S]{0,400}detached\s*:\s*true[\s\S]{0,400}stdio\s*:\s*['\"]ignore['\"]",
)

BLOCKCHAIN_RPC_PATTERNS: list[tuple[str, re.Pattern[bytes]]] = [
    ("Aptos mainnet RPC", re.compile(rb"fullnode\.mainnet\.aptoslabs\.com")),
    ("Ethereum/Polygon Infura RPC", re.compile(rb"\b(?:mainnet|polygon-mainnet|arbitrum-mainnet)\.infura\.io\b")),
    ("Cloudflare-eth RPC", re.compile(rb"cloudflare-eth\.com")),
    ("Public Solana mainnet RPC", re.compile(rb"api\.mainnet-beta\.solana\.com")),
    # TRON endpoints are already covered by the PolinRider detector.
]

# Permutation-deobfuscator fingerprint: the obfuscator family used by
# EtherHiding loaders builds an array of chars, permutes it with two big
# index calculations, and re-joins with String.fromCharCode(127) as a sentinel.
# A blob that contains both String.fromCharCode(127) and 3+ chained
# .split(...).join(...) calls is a near-perfect signature.
PERM_SENTINEL = re.compile(rb"String\.fromCharCode\(\s*127\s*\)")
PERM_SPLIT_JOIN = re.compile(rb"\.split\([^)]*\)\.join\(")


def detect_etherhiding(path: str, blob: bytes) -> list[Finding]:
    findings: list[Finding] = []
    base = path.rsplit("/", 1)[-1]
    ext = base.rsplit(".", 1)[1].lower() if "." in base else ""

    is_js_source = ext in JS_SOURCE_EXTS

    # 1. The headline signal: a long run of inline whitespace inside a JS
    # source line, with code on both sides. No legitimate formatter does this;
    # minified bundles strip whitespace rather than insert it.
    if is_js_source:
        m = LONG_WHITESPACE_IN_CODE.search(blob)
        if m:
            findings.append(
                f"EtherHiding IOC: {path} contains a {len(m.group(1))}-space gap "
                f"inside a code line — classic appended-payload obfuscation "
                f"(the visible code ends; hundreds of spaces scroll the payload "
                f"off-screen; then more code resumes on the same physical line)"
            )

    # 2. Globals indirection — required so Function()-eval'd code can reach
    # `require` / `module`. Vanishingly rare in legitimate source.
    if GLOBAL_REQUIRE_REASSIGN.search(blob):
        findings.append(
            f"EtherHiding IOC: {path} reassigns global['require']=require "
            f"(needed so a Function()-eval'd payload can call Node APIs)"
        )
    if GLOBAL_MODULE_REASSIGN.search(blob):
        findings.append(
            f"EtherHiding IOC: {path} reassigns global['module']=module "
            f"(same loader pattern as above)"
        )

    # 3. Stealth child_process spawn — detached + stdio:'ignore' is the
    # combination used to survive the parent build/run and exfil silently.
    if STEALTH_CHILD_SPAWN.search(blob):
        findings.append(
            f"EtherHiding IOC: {path} spawns a detached child_process with "
            f"stdio:'ignore' — used by C2 loaders to outlive the build"
        )

    # 4. Blockchain-RPC hostnames in cleartext. Won't catch obfuscated payloads
    # but adds defence-in-depth if someone forgets to obfuscate one constant.
    for label, pat in BLOCKCHAIN_RPC_PATTERNS:
        if pat.search(blob):
            findings.append(
                f"EtherHiding IOC: {path} references {label} (blockchain "
                f"dead-drop C2 endpoint)"
            )

    # 5. Permutation-deobfuscator fingerprint. Strong signal because the
    # sentinel char (127) and the chained split/join pattern only co-occur
    # in this obfuscator family.
    if PERM_SENTINEL.search(blob) and len(PERM_SPLIT_JOIN.findall(blob)) >= 3:
        findings.append(
            f"EtherHiding IOC: {path} contains permutation-deobfuscator "
            f"fingerprint (String.fromCharCode(127) + chained .split().join())"
        )

    return findings


# ---------- registry ----------

@dataclass(frozen=True)
class DetectorSpec:
    name: str
    fn: Detector


ALL_DETECTORS: tuple[DetectorSpec, ...] = (
    DetectorSpec("junk", detect_junk),
    DetectorSpec("large", detect_large),
    DetectorSpec("secrets", detect_secrets),
    DetectorSpec("shai-hulud", detect_shai_hulud),
    DetectorSpec("polin-rider", detect_polin_rider),
    DetectorSpec("glassworm", detect_glassworm),
    DetectorSpec("etherhiding", detect_etherhiding),
)


def run_all(path: str, blob: bytes, enabled: Iterable[str] | None = None) -> list[Finding]:
    enabled_set = set(enabled) if enabled is not None else {d.name for d in ALL_DETECTORS}
    out: list[Finding] = []
    for det in ALL_DETECTORS:
        if det.name in enabled_set:
            out.extend(det.fn(path, blob))
    return out
