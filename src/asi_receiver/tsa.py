"""RFC 3161 TSA client/parser and non-circular Merkle ledger for ASI Receiver v6.

Pure Python: hand-rolled ASN.1 DER encoder for TimeStampReq and a minimal DER
walker for TimeStampResp/TSTInfo.  No network access happens unless
``request_tsa`` is called explicitly, and that call validates the destination
host against an allowlist (default: freetsa.org only).

Merkle ledger (SPEC.md §4): domain-separated SHA-256 over
``archive/**``, ``signals/**`` and ``state/EVALUES.json`` ONLY.
``state/ACK.json`` and ``ledger/**`` are EXPLICITLY excluded so the anchored
ledger can never depend on artifacts derived from it (no circularity).
"""
from __future__ import annotations

import hashlib
import os
import ssl
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

# ------------------------------------------------------------------ DER basics

_OID_SHA256 = bytes.fromhex("2a864886f70d03040201")  # 2.16.840.1.101.3.4.2.1
_OID_SIGNED_DATA = bytes.fromhex("2a864886f70d010702")  # 1.2.840.113549.1.7.2
_OID_DATA = bytes.fromhex("2a864886f70d010701")  # 1.2.840.113549.1.7.1
OID_NAMES = {
    "2a864886f70d03040201": "2.16.840.1.101.3.4.2.1",
    "2a864886f70d010702": "1.2.840.113549.1.7.2",
    "2a864886f70d010701": "1.2.840.113549.1.7.1",
}


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _der_int(n: int) -> bytes:
    if n == 0:
        body = b"\x00"
    elif n > 0:
        body = n.to_bytes((n.bit_length() + 7) // 8, "big")
        if body[0] & 0x80:
            body = b"\x00" + body
    else:
        raise ValueError("negative integers unsupported")
    return _tlv(0x02, body)


def _der_bool(b: bool) -> bytes:
    return _tlv(0x01, b"\xff" if b else b"\x00")


def _der_oid(oid_hex: str | bytes) -> bytes:
    raw_oid = oid_hex if isinstance(oid_hex, (bytes, bytearray)) else bytes.fromhex(oid_hex)
    return _tlv(0x06, raw_oid)


def _der_octets(data: bytes) -> bytes:
    return _tlv(0x04, data)


def _der_seq(*parts: bytes) -> bytes:
    return _tlv(0x30, b"".join(parts))


def _der_set(*parts: bytes) -> bytes:
    return _tlv(0x31, b"".join(parts))


# ------------------------------------------------------------- DER walker

class _Elem:
    __slots__ = ("tag", "content", "start", "end")

    def __init__(self, tag: int, content: bytes, start: int, end: int):
        self.tag = tag
        self.content = content
        self.start = start
        self.end = end


def _parse_elem(data: bytes, off: int = 0) -> _Elem:
    if off >= len(data):
        raise ValueError("DER: unexpected end of data")
    tag = data[off]
    if off + 1 >= len(data):
        raise ValueError("DER: truncated length")
    lb = data[off + 1]
    p = off + 2
    if lb & 0x80:
        nb = lb & 0x7F
        if nb == 0 or nb > 4 or p + nb > len(data):
            raise ValueError("DER: bad length encoding")
        n = int.from_bytes(data[p:p + nb], "big")
        if data[p] == 0 and nb > 1:
            raise ValueError("DER: non-minimal length")
        p += nb
    else:
        n = lb
    end = p + n
    if end > len(data):
        raise ValueError("DER: content overruns buffer")
    return _Elem(tag, data[p:end], off, end)


def _children(elem: _Elem) -> list[_Elem]:
    out = []
    off = 0
    content = elem.content
    while off < len(content):
        ch = _parse_elem(content, off)
        out.append(ch)
        off = ch.end
    return out


# ------------------------------------------------------------ TimeStampReq

def build_tsq(digest_sha256: bytes, nonce: int | None = None) -> bytes:
    """RFC 3161 TimeStampReq DER: version v1, SHA-256 messageImprint,
    optional nonce, certReq=TRUE."""
    if not isinstance(digest_sha256, (bytes, bytearray)) or len(digest_sha256) != 32:
        raise ValueError("digest_sha256 must be 32 bytes")
    msg_imprint = _der_seq(
        _der_seq(_der_oid("2a864886f70d03040201")),  # AlgorithmIdentifier, params ABSENT
        _der_octets(bytes(digest_sha256)),           # hashedMessage
    )
    parts = [_der_int(1), msg_imprint]
    if nonce is not None:
        if not isinstance(nonce, int) or nonce < 0:
            raise ValueError("nonce must be a non-negative integer")
        parts.append(_der_int(nonce))
    parts.append(_der_bool(True))  # certReq
    return _der_seq(*parts)


# ------------------------------------------------------------ TimeStampResp

def _parse_gentime(s: str) -> datetime:
    s = s.strip()
    if not s.endswith("Z"):
        raise ValueError("GeneralizedTime must end with Z")
    s = s[:-1]
    if "." in s:
        head, frac = s.split(".", 1)
        s = head
        # normalize fractional seconds to microseconds
        frac = (frac + "000000")[:6]
    else:
        frac = "000000"
    if len(s) == 12:  # YYYYMMDDHHMM
        s += "00"
    dt = datetime.strptime(s, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    return dt.replace(microsecond=int(frac))


def _safe_children(elem: _Elem) -> list:
    try:
        return _children(elem)
    except ValueError:
        return []


def parse_tsr(tsr_der: bytes) -> dict:
    """Parse a TimeStampResp DER.  Returns dict with status, messageImprint
    hash, genTime, accuracy fields and effective_accuracy_sec."""
    resp = _parse_elem(tsr_der)
    if resp.tag != 0x30:
        raise ValueError("DER: TimeStampResp must be a SEQUENCE")
    kids = _children(resp)
    if not kids or kids[0].tag != 0x30:
        raise ValueError("DER: expected PKIStatusInfo SEQUENCE")
    status_kids = _children(kids[0])
    if not status_kids or status_kids[0].tag != 0x02:
        raise ValueError("DER: PKIStatus INTEGER missing")
    status = int.from_bytes(status_kids[0].content, "big")

    result = {
        "status": status,
        "status_ok": status in (0, 1),
        "token_present": len(kids) > 1,
        "tstinfo_present": False,
        "message_imprint_oid": None,
        "message_imprint_hash_hex": None,
        "serial_number": None,
        "gen_time": None,
        "accuracy_present": False,
        "accuracy_seconds": None,
        "accuracy_millis": None,
        "accuracy_micros": None,
        "effective_accuracy_sec": 1.0,
        "nonce": None,
    }
    if len(kids) < 2:
        return result

    token = kids[1]  # ContentInfo SEQUENCE (SignedData)
    # Locate TSTInfo SEQUENCE: version(INTEGER), policy(OID), messageImprint(SEQ), serial(INTEGER), genTime(0x18)
    def _is_tstinfo(elem: _Elem) -> bool:
        if elem.tag != 0x30:
            return False
        ck = _safe_children(elem)
        return (
            len(ck) >= 5
            and ck[0].tag == 0x02
            and ck[1].tag == 0x06
            and ck[2].tag == 0x30
            and ck[3].tag == 0x02
            and ck[4].tag == 0x18
        )

    tst = None
    stack = [token]
    while stack and tst is None:
        cur = stack.pop()
        if _is_tstinfo(cur):
            tst = cur
            break
        if cur.tag == 0x04:
            try:
                inner = _parse_elem(cur.content)
                stack.append(inner)
            except ValueError:
                pass
        elif cur.tag & 0x20:  # constructed (SEQUENCE, SET, EXPLICIT [n])
            for kid in reversed(_safe_children(cur)):
                stack.append(kid)
    if tst is None:
        return result

    result["tstinfo_present"] = True
    tkids = _children(tst)
    # version(0), policy(1), messageImprint(2), serialNumber(3), genTime(4), [accuracy(5)], ...
    msg_imprint = tkids[2]
    mi = _children(msg_imprint)
    alg = _children(mi[0])
    if alg and alg[0].tag == 0x06:
        oid_hex = alg[0].content.hex()
        result["message_imprint_oid"] = OID_NAMES.get(oid_hex, oid_hex)
    result["message_imprint_hash_hex"] = mi[1].content.hex()
    result["serial_number"] = int.from_bytes(tkids[3].content, "big")
    result["gen_time"] = _parse_gentime(tkids[4].content.decode("ascii"))
    for kid in tkids[5:]:
        if kid.tag == 0x30:  # RFC 3161 §2.4.2 Accuracy SEQUENCE
            acc_kids = _safe_children(kid)
            if acc_kids and all(ak.tag in (0x02, 0x80, 0x81) for ak in acc_kids):
                result["accuracy_present"] = True
                result["accuracy_seconds"] = 0
                result["accuracy_millis"] = 0
                result["accuracy_micros"] = 0
                for ak in acc_kids:
                    val = int.from_bytes(ak.content, "big")
                    if ak.tag == 0x02:
                        result["accuracy_seconds"] = val
                    elif ak.tag == 0x80:
                        result["accuracy_millis"] = val
                    elif ak.tag == 0x81:
                        result["accuracy_micros"] = val
                break
    eff = (result["accuracy_seconds"] or 0) \
        + (result["accuracy_millis"] or 0) / 1000.0 \
        + (result["accuracy_micros"] or 0) / 1_000_000.0
    result["effective_accuracy_sec"] = eff if result["accuracy_present"] else 1.0
    result["accuracy"] = {
        "seconds": result["accuracy_seconds"] or 0,
        "millis": result["accuracy_millis"] or 0,
        "micros": result["accuracy_micros"] or 0,
    }
    return result


# ------------------------------------------------------- pre-issuance check

def verify_pre_issuance(tsr_info: dict, expected_digest_hex: str,
                        target_time_iso: str) -> dict:
    """Check that the TSA token was issued strictly before the target time even
    with its accuracy window included (pre-issuance / foresight anchoring)."""
    if not isinstance(expected_digest_hex, str):
        raise ValueError("expected_digest_hex must be a hex string")
    exp = expected_digest_hex.lower().strip()
    if not all(c in "0123456789abcdef" for c in exp) or len(exp) % 2:
        raise ValueError("expected_digest_hex is not valid hex")
    t = target_time_iso.strip()
    if t.endswith("Z"):
        t = t[:-1] + "+00:00"
    target = datetime.fromisoformat(t)
    if target.tzinfo is None:
        raise ValueError("target_time_iso must be timezone-aware")
    target = target.astimezone(timezone.utc)

    digest_ok = (tsr_info.get("message_imprint_hash_hex") or "").lower() == exp
    status = tsr_info.get("status")
    gen_time = tsr_info.get("gen_time")
    acc = float(tsr_info.get("effective_accuracy_sec") or 0.0)
    pre_issuance_ok = False
    if gen_time is not None:
        if gen_time.tzinfo is None:
            gen_time = gen_time.replace(tzinfo=timezone.utc)
        pre_issuance_ok = gen_time + timedelta(seconds=acc) < target
    return {
        "status": status,
        "status_ok": status in (0, 1),
        "digest_match": digest_ok,
        "gen_time": gen_time.isoformat() if gen_time else None,
        "effective_accuracy_sec": acc,
        "gen_time_plus_acc": (gen_time + timedelta(seconds=acc)).isoformat()
        if gen_time else None,
        "target_time": target.isoformat(),
        "pre_issuance_ok": pre_issuance_ok,
        "verified": bool(status in (0, 1) and digest_ok and pre_issuance_ok),
    }


# ------------------------------------------------------------- network call

TSA_ALLOWED_HOSTS = ("freetsa.org",)


def request_tsa(digest_sha256: bytes, url: str = "https://freetsa.org/tsr",
                timeout: int = 20) -> bytes:
    """POST a TimeStampReq to the TSA (application/timestamp-query)."""
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError("TSA endpoint must be https")
    if parsed.hostname not in TSA_ALLOWED_HOSTS:
        raise ValueError(f"TSA host {parsed.hostname!r} not in allowlist "
                         f"{TSA_ALLOWED_HOSTS}")
    tsq = build_tsq(digest_sha256)
    req = urllib.request.Request(
        url, data=tsq, method="POST",
        headers={"Content-Type": "application/timestamp-query",
                 "User-Agent": "asi-receiver-v6/1.0"})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return resp.read()


# ------------------------------------------------------------- Merkle ledger

LEAF_PREFIX = b"ASI6-LEAF:"
NODE_PREFIX = b"ASI6-NODE:"
EMPTY_PREFIX = b"ASI6-EMPTY:"

# directories under repo_root that are ledger inputs
MERKLE_INPUT_DIRS = ("archive", "signals")
MERKLE_INPUT_FILES = ("state/EVALUES.json",)
# explicitly excluded (anti-circularity)
MERKLE_EXCLUDED_DIRS = ("ledger",)
MERKLE_EXCLUDED_FILES = ("state/ACK.json",)


def _leaf_hash(rel_path: str, content: bytes) -> bytes:
    return hashlib.sha256(
        LEAF_PREFIX + rel_path.encode("utf-8") + b"\x00"
        + hashlib.sha256(content).digest()).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def collect_merkle_inputs(repo_root: Path) -> list[tuple[str, bytes]]:
    """Deterministic sorted list of (relative_path, content) ledger inputs."""
    repo_root = Path(repo_root)
    entries: list[tuple[str, bytes]] = []
    for d in MERKLE_INPUT_DIRS:
        base = repo_root / d
        if not base.is_dir():
            continue
        for root, dirs, files in os.walk(base):
            dirs.sort()
            for fn in sorted(files):
                full = Path(root) / fn
                rel = full.relative_to(repo_root).as_posix()
                if rel in MERKLE_EXCLUDED_FILES:
                    continue
                if any(part in MERKLE_EXCLUDED_DIRS for part in
                       Path(rel).parts):
                    continue
                entries.append((rel, full.read_bytes()))
    for rel in MERKLE_INPUT_FILES:
        full = repo_root / rel
        if full.is_file():
            entries.append((rel, full.read_bytes()))
    entries.sort(key=lambda e: e[0])
    return entries


def compute_data_merkle_root(repo_root: Path) -> dict:
    """Non-circular data Merkle root over archive/**, signals/**,
    state/EVALUES.json (state/ACK.json and ledger/** excluded)."""
    repo_root = Path(repo_root)
    if not repo_root.is_dir():
        raise ValueError(f"repo_root {repo_root} is not a directory")
    entries = collect_merkle_inputs(repo_root)
    leaves = [(rel, _leaf_hash(rel, content)) for rel, content in entries]
    if not leaves:
        root = hashlib.sha256(EMPTY_PREFIX).digest()
        return {
            "data_merkle_root": root.hex(),
            "leaf_count": 0,
            "leaves": [],
            "inputs": [],
        }
    level = [(rel, h) for rel, h in leaves]
    leaf_hexes = [h.hex() for _, h in leaves]
    while len(level) > 1:
        nxt = []
        i = 0
        while i < len(level):
            if i + 1 < len(level):
                nxt.append(_node_hash(level[i][1], level[i + 1][1]))
                i += 2
            else:  # RFC 6962-style odd-leaf promotion
                nxt.append(level[i][1])
                i += 1
        level = [(None, h) for h in nxt]
    return {
        "data_merkle_root": level[0][1].hex(),
        "leaf_count": len(leaves),
        "leaves": leaf_hexes,
        "inputs": [rel for rel, _ in entries],
    }