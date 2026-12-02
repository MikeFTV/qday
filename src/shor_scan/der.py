"""A very small DER reader, just enough to name the algorithm inside a key or a certificate."""

from __future__ import annotations

import base64
import re
from datetime import datetime
from typing import List, Optional, Tuple

# Groups used in reports.
EXCHANGE = "exchange"
KEY = "key"
SIGNATURE = "signature"

OIDS = {
    "1.2.840.113549.1.1.1": "rsa",
    "1.2.840.113549.1.1.10": "rsa",
    "1.2.840.10045.2.1": "ec",
    "1.3.101.112": "ed25519",
    "1.3.101.113": "ed448",
    "1.3.101.110": "x25519",
    "1.3.101.111": "x448",
    "1.2.840.10040.4.1": "dsa",
    "1.2.840.113549.1.3.1": "dh",
}

CURVES = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
    "1.3.132.0.33": "P-224",
}

SIG_ALGS = {
    "1.2.840.113549.1.1.5": "sha1WithRSA",
    "1.2.840.113549.1.1.11": "sha256WithRSA",
    "1.2.840.113549.1.1.12": "sha384WithRSA",
    "1.2.840.113549.1.1.13": "sha512WithRSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
}


def tlv(b: bytes, i: int) -> Tuple[int, int, int]:
    """Return (tag, content_start, content_end) for the element starting at i."""
    tag = b[i]
    n = b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4:
            raise ValueError("bad length")
        n = int.from_bytes(b[i:i + k], "big")
        i += k
    if i + n > len(b):
        raise ValueError("truncated")
    return tag, i, i + n


def children(b: bytes, start: int, end: int) -> List[Tuple[int, int, int]]:
    out = []
    i = start
    while i < end:
        tag, s, e = tlv(b, i)
        out.append((tag, s, e))
        i = e
    return out


def decode_oid(raw: bytes) -> str:
    parts = [raw[0] // 40, raw[0] % 40]
    v = 0
    for x in raw[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(v)
            v = 0
    return ".".join(str(p) for p in parts)


def int_bits(raw: bytes) -> int:
    return int.from_bytes(raw, "big").bit_length()


class KeyInfo:
    def __init__(self, label: str, group: str, kind: str = "", bits: int = 0):
        self.label = label
        self.group = group
        self.kind = kind
        self.bits = bits


def describe(kind: str, bits: int = 0, curve: str = "") -> KeyInfo:
    if kind == "rsa":
        size = " %d" % bits if bits else ""
        return KeyInfo("RSA%s" % size, KEY, kind, bits)
    if kind == "ec":
        return KeyInfo("EC %s" % (curve or "(unknown curve)"), KEY, kind)
    if kind == "ed25519":
        return KeyInfo("Ed25519", SIGNATURE, kind)
    if kind == "ed448":
        return KeyInfo("Ed448", SIGNATURE, kind)
    if kind == "x25519":
        return KeyInfo("X25519", EXCHANGE, kind)
    if kind == "x448":
        return KeyInfo("X448", EXCHANGE, kind)
    if kind == "dsa":
        return KeyInfo("DSA", SIGNATURE, kind)
    if kind == "dh":
        return KeyInfo("Diffie-Hellman", EXCHANGE, kind)
    return KeyInfo(kind, KEY, kind)


def spki(b: bytes, s: int, e: int) -> Optional[KeyInfo]:
    """Read a SubjectPublicKeyInfo body (content of the outer SEQUENCE)."""
    parts = children(b, s, e)
    alg = children(b, parts[0][1], parts[0][2])
    oid = decode_oid(b[alg[0][1]:alg[0][2]])
    kind = OIDS.get(oid)
    if kind is None:
        return None
    if kind == "rsa":
        bs = parts[1]
        inner = bs[1] + 1  # skip unused-bits byte
        _, rs, re_ = tlv(b, inner)
        ints = children(b, rs, re_)
        modulus = b[ints[0][1]:ints[0][2]]
        return describe("rsa", int_bits(modulus))
    if kind == "ec":
        curve = ""
        if len(alg) > 1 and alg[1][0] == 0x06:
            curve = CURVES.get(decode_oid(b[alg[1][1]:alg[1][2]]), "")
            if not curve:
                curve = decode_oid(b[alg[1][1]:alg[1][2]])
        return describe("ec", curve=curve)
    return describe(kind)


def _time(b: bytes, tag: int, s: int, e: int) -> Optional[str]:
    txt = b[s:e].decode("ascii", "replace")
    try:
        if tag == 0x17:
            d = datetime.strptime(txt, "%y%m%d%H%M%SZ")
        else:
            d = datetime.strptime(txt, "%Y%m%d%H%M%SZ")
    except ValueError:
        return None
    return d.strftime("%Y-%m-%d")


def _common_name(b: bytes, s: int, e: int) -> str:
    for _, rs, re_ in children(b, s, e):
        for _, as_, ae in children(b, rs, re_):
            kv = children(b, as_, ae)
            if len(kv) == 2 and decode_oid(b[kv[0][1]:kv[0][2]]) == "2.5.4.3":
                return b[kv[1][1]:kv[1][2]].decode("utf-8", "replace")
    return ""


def certificate(b: bytes) -> Optional[KeyInfo]:
    _, s, e = tlv(b, 0)
    tbs_tag, ts, te = tlv(b, s)
    f = children(b, ts, te)
    off = 1 if f[0][0] == 0xA0 else 0
    sig_alg = children(b, f[off + 1][1], f[off + 1][2])
    sig_oid = decode_oid(b[sig_alg[0][1]:sig_alg[0][2]])
    validity = children(b, f[off + 3][1], f[off + 3][2])
    not_after = _time(b, validity[1][0], validity[1][1], validity[1][2])
    cn = _common_name(b, f[off + 4][1], f[off + 4][2])
    info = spki(b, f[off + 5][1], f[off + 5][2])
    if info is None:
        return None
    extra = []
    if cn:
        extra.append("CN=%s" % cn)
    if not_after:
        extra.append("expires %s" % not_after)
    extra.append("signed with %s" % SIG_ALGS.get(sig_oid, sig_oid))
    info.label = "%s certificate (%s)" % (info.label, ", ".join(extra))
    return info


def _first_int_bits(b: bytes, index: int) -> int:
    _, s, e = tlv(b, 0)
    ints = children(b, s, e)
    return int_bits(b[ints[index][1]:ints[index][2]])


def pem_key(kind: str, b: bytes) -> Optional[KeyInfo]:
    """Describe the body of a PEM block, kind being the text after BEGIN."""
    try:
        if kind == "CERTIFICATE":
            return certificate(b)
        if kind == "PUBLIC KEY":
            _, s, e = tlv(b, 0)
            return spki(b, s, e)
        if kind == "PRIVATE KEY":
            _, s, e = tlv(b, 0)
            f = children(b, s, e)
            return _pkcs8(b, f)
        if kind == "RSA PRIVATE KEY":
            return describe("rsa", _first_int_bits(b, 1))
        if kind == "RSA PUBLIC KEY":
            return describe("rsa", _first_int_bits(b, 0))
        if kind == "EC PRIVATE KEY":
            _, s, e = tlv(b, 0)
            for tag, cs, ce in children(b, s, e):
                if tag == 0xA0:
                    _, os_, oe = tlv(b, cs)
                    oid = decode_oid(b[os_:oe])
                    return describe("ec", curve=CURVES.get(oid, oid))
            return describe("ec")
        if kind == "DSA PRIVATE KEY":
            return describe("dsa")
        if kind == "OPENSSH PRIVATE KEY":
            return openssh_private(b)
    except (ValueError, IndexError):
        return None
    return None


def _pkcs8(b: bytes, f) -> Optional[KeyInfo]:
    alg = children(b, f[1][1], f[1][2])
    oid = decode_oid(b[alg[0][1]:alg[0][2]])
    kind = OIDS.get(oid)
    if kind == "rsa":
        _, rs, re_ = tlv(b, f[2][1])
        ints = children(b, rs, re_)
        return describe("rsa", int_bits(b[ints[1][1]:ints[1][2]]))
    if kind == "ec":
        curve = ""
        if len(alg) > 1 and alg[1][0] == 0x06:
            c = decode_oid(b[alg[1][1]:alg[1][2]])
            curve = CURVES.get(c, c)
        return describe("ec", curve=curve)
    if kind:
        return describe(kind)
    return None


def _ssh_string(b: bytes, i: int) -> Tuple[bytes, int]:
    n = int.from_bytes(b[i:i + 4], "big")
    if i + 4 + n > len(b):
        raise ValueError("truncated")
    return b[i + 4:i + 4 + n], i + 4 + n


def ssh_blob(b: bytes) -> Optional[KeyInfo]:
    """Describe an SSH public key blob (the base64 part of an authorized_keys line)."""
    try:
        name, i = _ssh_string(b, 0)
        t = name.decode("ascii", "replace")
        if t == "ssh-rsa":
            _, i = _ssh_string(b, i)
            n, i = _ssh_string(b, i)
            return KeyInfo("RSA %d SSH key" % int_bits(n), SIGNATURE, "rsa", int_bits(n))
        if t == "ssh-ed25519" or t.startswith("sk-ssh-ed25519"):
            return KeyInfo("Ed25519 SSH key", SIGNATURE, "ed25519")
        if t == "ssh-dss":
            return KeyInfo("DSA SSH key", SIGNATURE, "dsa")
        m = re.match(r"(?:sk-)?ecdsa-sha2-nistp(\d+)", t)
        if m:
            return KeyInfo("ECDSA P-%s SSH key" % m.group(1), SIGNATURE, "ec")
    except (ValueError, IndexError):
        return None
    return None


def openssh_private(b: bytes) -> Optional[KeyInfo]:
    magic = b"openssh-key-v1\x00"
    if not b.startswith(magic):
        return None
    i = len(magic)
    for _ in range(3):
        _, i = _ssh_string(b, i)
    i += 4  # number of keys
    blob, _ = _ssh_string(b, i)
    info = ssh_blob(blob)
    if info:
        info.label = info.label.replace("SSH key", "SSH private key")
    return info


PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.S)


def pem_blocks(text: str):
    """Yield (offset, kind, der_bytes_or_None, encrypted) for each PEM block."""
    for m in PEM_RE.finditer(text):
        kind = m.group(1)
        lines = [ln.strip() for ln in m.group(2).strip().splitlines()]
        encrypted = any(ln.startswith("DEK-Info") or "ENCRYPTED" in ln for ln in lines if ":" in ln)
        body = "".join(ln for ln in lines if ln and ":" not in ln)
        try:
            raw = base64.b64decode(body + "=" * (-len(body) % 4))
        except ValueError:
            raw = None
        yield m.start(), kind, raw, encrypted
