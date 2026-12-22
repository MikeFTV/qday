"""Walk a folder and list the places that use public-key crypto a quantum computer would break."""

from __future__ import annotations

import base64
import fnmatch
import os
import re
from dataclasses import dataclass, asdict
from typing import Iterable, Iterator, List, Optional

from . import der
from .der import EXCHANGE, KEY, SIGNATURE

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "vendor", ".venv", "venv", "__pycache__",
             "dist", "build", "target", ".tox", ".mypy_cache", ".idea"}
DOC_SUFFIXES = {".md", ".rst", ".txt", ".adoc"}
SKIP_SUFFIXES = {".lock", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".woff", ".woff2",
                 ".map", ".min.js"}
MAX_SIZE = 1_000_000
IGNORE_MARK = "qday: ignore"
UNREADABLE = {
    "RSA PRIVATE KEY": "RSA private key (size unreadable)",
    "EC PRIVATE KEY": "EC private key (curve unreadable)",
    "DSA PRIVATE KEY": "DSA private key",
    "OPENSSH PRIVATE KEY": "OpenSSH private key (type unreadable)",
    "PRIVATE KEY": "private key (algorithm unreadable)",
    "ENCRYPTED PRIVATE KEY": "encrypted private key (algorithm hidden)",
}


@dataclass
class Finding:
    path: str
    line: int
    group: str
    label: str
    rule: str

    def as_dict(self):
        return asdict(self)


def _r(pattern: str, flags: int = 0):
    return re.compile(pattern, flags)


# (rule id, regex, group, label)
RULES = [
    ("jwt-asym", _r(r"""["'](RS|PS|ES)(256|384|512)["']|["']ES256K["']|["']EdDSA["']"""), SIGNATURE,
     "asymmetric JWT algorithm"),
    ("webcrypto", _r(r"""name\s*:\s*["'](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|Ed25519|X25519)["']"""),
     EXCHANGE, "WebCrypto public-key algorithm"),
    ("php-openssl-key", _r(r"\bopenssl_pkey_new\b|\bOPENSSL_KEYTYPE_(RSA|EC|DSA|DH)\b"), KEY,
     "PHP OpenSSL key generation"),
    ("php-openssl-enc", _r(r"\bopenssl_(public_encrypt|private_decrypt|seal|open|dh_compute_key|pkey_derive)\b"),
     EXCHANGE, "PHP OpenSSL public-key encryption or key agreement"),
    ("php-openssl-sign", _r(r"\bopenssl_(sign|verify)\b"), SIGNATURE, "PHP OpenSSL signature"),
    ("php-sodium-box", _r(r"\bsodium_crypto_(box|kx|scalarmult)\w*|\bcrypto_(box|kx|scalarmult)\w*\("),
     EXCHANGE, "libsodium X25519 box or key exchange"),
    ("php-sodium-sign", _r(r"\bsodium_crypto_sign\w*"), SIGNATURE, "libsodium Ed25519 signature"),
    ("phpseclib", _r(r"\b(RSA|EC|DSA|DH)::(createKey|load|loadPrivateKey|loadPublicKey)\b"), KEY,
     "phpseclib key"),
    ("node-keygen", _r(r"""generateKeyPair(Sync)?\(\s*["'](rsa|rsa-pss|ec|ed25519|ed448|x25519|x448|dsa|dh)["']"""),
     KEY, "Node key pair generation"),
    ("node-ecdh", _r(r"\bcreateECDH\b|\bcreateDiffieHellman(Group)?\b|\bdiffieHellman\("), EXCHANGE,
     "Node key agreement"),
    ("node-rsa-enc", _r(r"\b(publicEncrypt|privateDecrypt)\("), EXCHANGE, "Node RSA encryption"),
    ("py-keygen", _r(r"\b(rsa|ec|dsa|dh)\.generate_(private_key|parameters)\b|\bRSA\.generate\(|\bECC\.generate\("),
     KEY, "Python key generation"),
    ("py-x25519", _r(r"\bX25519PrivateKey\b|\bX448PrivateKey\b|\bec\.ECDH\b"), EXCHANGE,
     "Python key agreement"),
    ("py-ed25519", _r(r"\bEd25519PrivateKey\b|\bEd448PrivateKey\b|\bEd25519PublicKey\b"), SIGNATURE,
     "Python Ed25519 signature"),
    ("go-keygen", _r(r"\b(rsa|ecdsa)\.GenerateKey\b|\bed25519\.GenerateKey\b"), KEY, "Go key generation"),
    ("go-ecdh", _r(r"\becdh\.(X25519|P256|P384|P521)\b|\belliptic\.P(224|256|384|521)\b"), EXCHANGE,
     "Go elliptic curve"),
    ("java-keygen", _r(r"""KeyPairGenerator\.getInstance\(\s*"(RSA|EC|DSA|DH|Ed25519|EdDSA|X25519|XDH)\""""), KEY,
     "Java key pair generation"),
    ("java-agree", _r(r"""KeyAgreement\.getInstance\(\s*"(ECDH|DH|XDH|X25519)\""""), EXCHANGE,
     "Java key agreement"),
    ("java-sig", _r(r"""Signature\.getInstance\(\s*"\w*with(RSA|ECDSA|DSA)\w*\""""), SIGNATURE,
     "Java signature"),
    ("java-rsa-enc", _r(r"""Cipher\.getInstance\(\s*"RSA"""), EXCHANGE, "Java RSA encryption"),
    ("ssh-keygen", _r(r"\bssh-keygen\b[^\n]*?-t\s+(rsa|ecdsa|dsa|ed25519)\b"), SIGNATURE,
     "ssh-keygen key type"),
    ("openssl-gen", _r(r"\bopenssl\s+(genrsa|dsaparam|gendsa|dhparam|ecparam)\b|\bopenssl\s+genpkey\b[^\n]*?"
                       r"-algorithm\s+(RSA|EC|X25519|X448|ED25519|ED448|DH)\b|-newkey\s+(rsa|ec)\b",
                       re.I), KEY, "openssl key generation"),
]

IMPORT_LINE = re.compile(r"\s*(import\s|from\s+\S+\s+import\s|use\s+\S+;|#include\b)")
SSH_LINE = re.compile(
    r"(?:^|\s)((?:sk-)?(?:ssh-rsa|ssh-ed25519|ssh-dss|ecdsa-sha2-nistp\d+)(?:@openssh\.com)?)\s+([A-Za-z0-9+/=]{20,})")


def _ignored(rel: str, name: str, patterns: Iterable[str]) -> bool:
    """True when a path, or its bare name, matches one of the --ignore patterns."""
    return any(fnmatch.fnmatch(rel, g.rstrip("/")) or fnmatch.fnmatch(name, g.rstrip("/")) for g in patterns)


def iter_files(root: str, ignore: Iterable[str] = (), deps: bool = False) -> Iterator[str]:
    ignore = list(ignore)
    if os.path.isfile(root):
        name = os.path.basename(root)
        if not _ignored(name, name, ignore) and not _ignored(root, name, ignore):
            yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        skip = set() if deps else SKIP_DIRS
        reldir = os.path.relpath(dirpath, root)
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in skip and d != ".git" and not _ignored(
                d if reldir == "." else os.path.join(reldir, d), d, ignore))
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            if _ignored(rel, name, ignore):
                continue
            if any(name.endswith(s) for s in SKIP_SUFFIXES):
                continue
            yield full


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def scan_file(path: str, display: Optional[str] = None) -> Optional[List[Finding]]:
    """Return the findings of one file, or None when the file was not scanned."""
    display = display or path
    try:
        if os.path.getsize(path) > MAX_SIZE:
            return None
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    findings: List[Finding] = []
    suffix = os.path.splitext(path)[1].lower()

    if suffix in (".der", ".cer") and data[:1] == b"\x30":
        try:
            info = der.certificate(data)
        except (ValueError, IndexError):
            info = None
        if info:
            findings.append(Finding(display, 1, info.group, info.label, "cert-der"))
        return findings
    if b"\0" in data[:4096]:
        return None

    text = data.decode("utf-8", "replace")
    lines = text.split("\n")
    ignored = {i + 1 for i, ln in enumerate(lines) if IGNORE_MARK in ln}

    for offset, kind, raw, encrypted in der.pem_blocks(text):
        line = _line_of(text, offset)
        if line in ignored or line - 1 in ignored:
            continue
        info = None
        if raw is not None and not encrypted:
            info = der.pem_key(kind, raw)
        if info:
            suffixes = {"CERTIFICATE": "", "PUBLIC KEY": " public key", "PRIVATE KEY": " private key",
                        "RSA PRIVATE KEY": " private key", "RSA PUBLIC KEY": " public key",
                        "EC PRIVATE KEY": " private key", "DSA PRIVATE KEY": " private key",
                        "OPENSSH PRIVATE KEY": ""}
            label = info.label
            if kind != "CERTIFICATE" and kind != "OPENSSH PRIVATE KEY":
                label += suffixes.get(kind, "")
            findings.append(Finding(display, line, info.group, label, "pem"))
        elif kind in UNREADABLE:
            findings.append(Finding(display, line, KEY, UNREADABLE[kind], "pem"))

    is_doc = suffix in DOC_SUFFIXES
    for n, ln in enumerate(lines, 1):
        if n in ignored or len(ln) > 2000:
            continue
        m = SSH_LINE.search(ln)
        if m:
            try:
                blob = base64.b64decode(m.group(2) + "=" * (-len(m.group(2)) % 4))
            except ValueError:
                blob = b""
            info = der.ssh_blob(blob)
            if info:
                findings.append(Finding(display, n, info.group, info.label, "ssh-pub"))
        if is_doc:
            continue
        if IMPORT_LINE.match(ln):
            # Skip the import statement itself, but still scan what follows a ';'.
            ln = ln.partition(";")[2]
            if not ln.strip():
                continue
        if ln.lstrip().startswith(("#", "//")) and "ssh-keygen" not in ln and "openssl" not in ln:
            continue
        for rid, rx, group, label in RULES:
            if rx.search(ln):
                findings.append(Finding(display, n, group, label, rid))
                break
    return findings


def scan(paths: Iterable[str], ignore: Iterable[str] = (), deps: bool = False):
    """Scan paths. Returns (findings, number_of_files_scanned)."""
    findings: List[Finding] = []
    count = 0
    seen = set()
    for root in paths:
        base = root if os.path.isdir(root) else os.path.dirname(root) or "."
        for full in iter_files(root, ignore, deps):
            real = os.path.realpath(full)
            if real in seen:
                continue
            seen.add(real)
            res = scan_file(full, os.path.relpath(full, base))
            if res is None:
                continue
            count += 1
            findings.extend(res)
    findings.sort(key=lambda f: (f.path, f.line))
    return findings, count
