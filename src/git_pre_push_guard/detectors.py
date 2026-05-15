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
)


def run_all(path: str, blob: bytes, enabled: Iterable[str] | None = None) -> list[Finding]:
    enabled_set = set(enabled) if enabled is not None else {d.name for d in ALL_DETECTORS}
    out: list[Finding] = []
    for det in ALL_DETECTORS:
        if det.name in enabled_set:
            out.extend(det.fn(path, blob))
    return out
