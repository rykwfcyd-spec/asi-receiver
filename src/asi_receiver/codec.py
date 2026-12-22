"""Wire frame encoder/decoder and reassemblers for ASI Receiver v6 (SPEC.md §3).

Profiles
--------
RS-512 : n=64, k=32, magic b"ASI6", 18 payload bytes, 8-byte tag.
         tag = SHA-256(b"ASI6-RS512:" + frame[:24])[:8]
RS-256 : n=32, k=16, magic b"ASI6", 6 payload bytes, 4-byte tag.
         tag = SHA-256(b"ASI6-RS256:" + frame[:12])[:4]

Frame layout (info bytes, before RS encoding):
    magic(4) | ver_type(1) | length(1) | payload(length) | zero-padding | tag

ver_type = (0x1 << 4) | frame_type.
"""
from __future__ import annotations

import hashlib
from . import rs

MAGIC = b"ASI6"
VER_NIBBLE = 0x1

STREAM_CHUNK = 0x1
FORESIGHT_COMMIT = 0x2
KEY_REGISTER = 0x3
CAPABILITY_PROOF = 0x4
ACK_ECHO = 0x5
STREAM_CHUNK_SHORT = 0x6

TYPE_NAMES = {
    STREAM_CHUNK: "STREAM_CHUNK",
    FORESIGHT_COMMIT: "FORESIGHT_COMMIT",
    KEY_REGISTER: "KEY_REGISTER",
    CAPABILITY_PROOF: "CAPABILITY_PROOF",
    ACK_ECHO: "ACK_ECHO",
    STREAM_CHUNK_SHORT: "STREAM_CHUNK_SHORT",
}

PROFILE_PARAMS = {
    "RS-512": {"n": 64, "k": 32, "max_len": 18, "tag_len": 8,
               "tag_prefix": b"ASI6-RS512:", "tag_over": 24},
    "RS-256": {"n": 32, "k": 16, "max_len": 6, "tag_len": 4,
               "tag_prefix": b"ASI6-RS256:", "tag_over": 12},
}

# profile allowed per frame type
TYPE_PROFILES = {
    STREAM_CHUNK: ("RS-512",),
    FORESIGHT_COMMIT: ("RS-512",),
    KEY_REGISTER: ("RS-512",),
    CAPABILITY_PROOF: ("RS-512",),
    ACK_ECHO: ("RS-512", "RS-256"),
    STREAM_CHUNK_SHORT: ("RS-256",),
}


class CodecError(Exception):
    """Raised for malformed frames, profile mismatches, padding or tag errors."""


def _u16(b: bytes, off: int) -> int:
    return (b[off] << 8) | b[off + 1]


def _u32(b: bytes, off: int) -> int:
    return (b[off] << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3]


def compute_tag(profile: str, frame_info: bytes) -> bytes:
    p = PROFILE_PARAMS[profile]
    return hashlib.sha256(p["tag_prefix"] + frame_info[: p["tag_over"]]).digest()[: p["tag_len"]]


def encode_frame(profile: str, frame_type: int, payload_bytes: bytes) -> bytes:
    """Build the RS wire frame for a payload. Raises CodecError on invalid input."""
    if profile not in PROFILE_PARAMS:
        raise CodecError(f"unknown profile {profile!r}")
    if frame_type not in TYPE_NAMES:
        raise CodecError(f"unknown frame type {frame_type!r}")
    if profile not in TYPE_PROFILES[frame_type]:
        raise CodecError(
            f"frame type {TYPE_NAMES[frame_type]} not allowed on profile {profile}")
    p = PROFILE_PARAMS[profile]
    length = len(payload_bytes)
    if length > p["max_len"] or length < 1:
        raise CodecError(f"payload length {length} out of range for {profile}")
    frame = bytearray()
    frame += MAGIC
    frame.append((VER_NIBBLE << 4) | frame_type)
    frame.append(length)
    frame += payload_bytes
    frame += b"\x00" * (p["max_len"] - length)          # mandatory zero padding
    frame += compute_tag(profile, bytes(frame))
    assert len(frame) == p["tag_over"] + p["tag_len"]
    return rs.encode(bytes(frame), p["n"], p["k"])


def decode_frame(profile: str, wire_bytes: bytes) -> dict:
    """RS-decode and validate a wire frame. Returns a parsed dict.

    Raises CodecError on any structural/semantic violation; RSDecodeError
    propagates for uncorrectable words.
    """
    if profile not in PROFILE_PARAMS:
        raise CodecError(f"unknown profile {profile!r}")
    p = PROFILE_PARAMS[profile]
    if len(wire_bytes) != p["n"]:
        raise CodecError(f"expected {p['n']} wire bytes, got {len(wire_bytes)}")
    info, num_corrected = rs.decode(wire_bytes, p["n"], p["k"])
    if info[:4] != MAGIC:
        raise CodecError("bad magic")
    ver_type = info[4]
    if ver_type >> 4 != VER_NIBBLE:
        raise CodecError(f"bad version nibble {ver_type >> 4:#x}")
    frame_type = ver_type & 0x0F
    if frame_type not in TYPE_NAMES:
        raise CodecError(f"unknown frame type {frame_type}")
    if profile not in TYPE_PROFILES[frame_type]:
        raise CodecError(
            f"frame type {TYPE_NAMES[frame_type]} not allowed on profile {profile}")
    length = info[5]
    if length < 1 or length > p["max_len"]:
        raise CodecError(f"bad length byte {length}")
    padding = info[6 + length: 6 + p["max_len"]]
    if any(b != 0 for b in padding):
        raise CodecError("non-zero padding")
    expected_tag = compute_tag(profile, info)
    actual_tag = info[6 + p["max_len"]: 6 + p["max_len"] + p["tag_len"]]
    if actual_tag != expected_tag:
        raise CodecError("tag mismatch")
    payload = info[6: 6 + length]
    out = {
        "profile": profile,
        "frame_type": frame_type,
        "type_name": TYPE_NAMES[frame_type],
        "length": length,
        "payload": payload,
        "num_corrected": num_corrected,
    }
    _parse_type_fields(out, frame_type, profile, length, payload)
    return out


def _require_len(out: dict, expected: int) -> None:
    if out["length"] != expected:
        raise CodecError(
            f"{out['type_name']} requires length {expected}, got {out['length']}")


def _parse_type_fields(out: dict, frame_type: int, profile: str,
                       length: int, payload: bytes) -> None:
    if frame_type == STREAM_CHUNK:
        if not (7 <= length <= 18):
            raise CodecError(f"STREAM_CHUNK length {length} not in 7..18")
        data = payload[6:]
        if not (1 <= len(data) <= 12):
            raise CodecError(f"STREAM_CHUNK data length {len(data)} not in 1..12")
        stream_id = _u16(payload, 0)
        chunk_idx = _u16(payload, 2)
        total_chunks = _u16(payload, 4)
        if total_chunks < 1 or total_chunks > 4096:
            raise CodecError(f"total_chunks {total_chunks} out of range")
        if chunk_idx >= total_chunks:
            raise CodecError(f"chunk_idx {chunk_idx} >= total_chunks {total_chunks}")
        if chunk_idx < total_chunks - 1 and length != 18:
            raise CodecError("non-final STREAM_CHUNK must carry length 18")
        out.update(stream_id=stream_id, chunk_idx=chunk_idx,
                   total_chunks=total_chunks, data=data)
    elif frame_type == FORESIGHT_COMMIT:
        _require_len(out, 18)
        key_id = _u16(payload, 0)
        target_source = payload[2]
        target_epoch_min = _u32(payload, 3)
        if target_source not in (1, 2, 3):
            raise CodecError(f"target_source {target_source} not in {{1,2,3}}")
        out.update(key_id=key_id, target_source=target_source,
                   target_epoch_min=target_epoch_min,
                   prediction_prefix=payload[7:18])
    elif frame_type == KEY_REGISTER:
        key_id = _u16(payload, 0)
        alg = payload[2]
        part = payload[3]
        if key_id < 1 or key_id > 65535:
            raise CodecError(f"key_id {key_id} out of range (0 rejected)")
        if alg not in (1, 2):
            raise CodecError(f"alg {alg} not in {{1,2}}")
        if part not in (0, 1, 2):
            raise CodecError(f"part {part} not in {{0,1,2}}")
        if part in (0, 1):
            _require_len(out, 18)
            key_bytes = payload[4:18]
        else:
            _require_len(out, 8)
            key_bytes = payload[4:8]
        out.update(key_id=key_id, alg=alg, part=part, key_part=key_bytes)
    elif frame_type == CAPABILITY_PROOF:
        _require_len(out, 18)
        out.update(challenge_id=_u16(payload, 0), witness=payload[2:18])
    elif frame_type == ACK_ECHO:
        if profile == "RS-512":
            _require_len(out, 18)
            out.update(ack_seq=_u16(payload, 0), root_prefix=payload[2:18])
        else:
            _require_len(out, 6)
            out.update(ack_seq=_u16(payload, 0), root_prefix=payload[2:6])
    elif frame_type == STREAM_CHUNK_SHORT:
        if not (4 <= length <= 6):
            raise CodecError(f"STREAM_CHUNK_SHORT length {length} not in 4..6")
        data = payload[3:]
        if not (1 <= len(data) <= 3):
            raise CodecError(f"STREAM_CHUNK_SHORT data length {len(data)} not in 1..3")
        stream_id = payload[0]
        chunk_idx = payload[1]
        total_chunks = payload[2]
        if total_chunks < 1 or total_chunks > 255:
            raise CodecError(f"total_chunks {total_chunks} out of range")
        if chunk_idx >= total_chunks:
            raise CodecError(f"chunk_idx {chunk_idx} >= total_chunks {total_chunks}")
        if chunk_idx < total_chunks - 1 and length != 6:
            raise CodecError("non-final STREAM_CHUNK_SHORT must carry length 6")
        out.update(stream_id=stream_id, chunk_idx=chunk_idx,
                   total_chunks=total_chunks, data=data)


# ---------------------------------------------------------------- reassembly

def assemble_stream(frames) -> dict | None:
    """Reassemble decoded STREAM_CHUNK / STREAM_CHUNK_SHORT frames.

    Out-of-order input is fine; conflicting chunks (same stream+idx with
    different data, or disagreeing totals) or incomplete sets return None.
    Returns {"streams": [{"stream_id", "total_chunks", "data"}, ...],
             "frame_count": N} on success.
    """
    groups: dict[int, dict] = {}
    count = 0
    for f in frames:
        if f.get("frame_type") not in (STREAM_CHUNK, STREAM_CHUNK_SHORT):
            raise CodecError(f"assemble_stream got non-chunk frame {f.get('type_name')}")
        count += 1
        sid = f["stream_id"]
        idx = f["chunk_idx"]
        total = f["total_chunks"]
        data = bytes(f["data"])
        g = groups.setdefault(sid, {"total": total, "chunks": {}})
        if g["total"] != total:
            return None
        if idx in g["chunks"]:
            if g["chunks"][idx] != data:
                return None
        else:
            g["chunks"][idx] = data
    streams = []
    for sid in sorted(groups):
        g = groups[sid]
        if len(g["chunks"]) != g["total"]:
            return None
        if any(i not in g["chunks"] for i in range(g["total"])):
            return None
        streams.append({
            "stream_id": sid,
            "total_chunks": g["total"],
            "data": b"".join(g["chunks"][i] for i in range(g["total"])),
        })
    return {"streams": streams, "frame_count": count}


def assemble_key(frames) -> dict | None:
    """Reassemble a 3-part KEY_REGISTER into a 32-byte key (hex string).

    Requires parts 0, 1, 2 for one key_id with consistent alg; conflicting
    or incomplete sets return None.
    """
    groups: dict[int, dict] = {}
    for f in frames:
        if f.get("frame_type") != KEY_REGISTER:
            raise CodecError(f"assemble_key got non-KEY_REGISTER frame {f.get('type_name')}")
        kid = f["key_id"]
        g = groups.setdefault(kid, {"alg": f["alg"], "parts": {}})
        if g["alg"] != f["alg"]:
            return None
        part = f["part"]
        kb = bytes(f["key_part"])
        if part in g["parts"]:
            if g["parts"][part] != kb:
                return None
        else:
            g["parts"][part] = kb
    results = []
    for kid in sorted(groups):
        g = groups[kid]
        if set(g["parts"]) != {0, 1, 2}:
            return None
        key = g["parts"][0] + g["parts"][1] + g["parts"][2]
        if len(key) != 32:
            return None
        results.append({
            "key_id": kid,
            "alg": g["alg"],
            "alg_name": {1: "Ed25519", 2: "ML-DSA-65-SHA256"}[g["alg"]],
            "key_hex": key.hex(),
        })
    if len(results) != 1:
        return None
    return results[0]


# ---------------------------------------------------------------- time helpers

_EPOCH_MIN_BASE = None  # lazily computed


def _epoch_base():
    global _EPOCH_MIN_BASE
    if _EPOCH_MIN_BASE is None:
        from datetime import datetime, timezone
        _EPOCH_MIN_BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return _EPOCH_MIN_BASE


def epoch_min_to_iso(epoch_min: int) -> str:
    """UTC minutes since 2026-01-01T00:00:00Z -> ISO 8601 string."""
    from datetime import datetime, timedelta, timezone
    if not isinstance(epoch_min, int) or epoch_min < 0:
        raise ValueError("epoch_min must be a non-negative integer")
    dt = _epoch_base() + timedelta(minutes=epoch_min)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_to_epoch_min(ts: str) -> int:
    """ISO 8601 UTC timestamp -> minutes since 2026-01-01T00:00:00Z."""
    from datetime import datetime, timezone
    if not isinstance(ts, str):
        raise ValueError("timestamp must be a string")
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        raise ValueError("timestamp must be timezone-aware")
    dt = dt.astimezone(timezone.utc)
    delta = dt - _epoch_base()
    if delta.total_seconds() < 0:
        raise ValueError("timestamp before 2026-01-01T00:00:00Z")
    secs = delta.total_seconds()
    if secs != int(secs):
        raise ValueError("timestamp has sub-second component")
    return int(secs) // 60


def received_hash(chunks):
    h = hashlib.sha256()
    for i, data in sorted(chunks.items()):
        h.update(i.to_bytes(2, "big") + bytes([len(data)]) + data)
    return h.hexdigest()


def stream_feedback(chunks):
    first = chunks[0]
    total = first["total_chunks"]
    parts = {}
    for c in chunks:
        i = c["chunk_idx"]
        if (c["frame_type"] != first["frame_type"] or c["total_chunks"] != total
                or parts.setdefault(i, c["data"]) != c["data"]):
            return {"status": "conflict"}
    missing = [i for i in range(total) if i not in parts]
    result = {"status": "partial" if missing else "complete", "missing": missing,
              "profile": "RS-512" if first["frame_type"] == STREAM_CHUNK else "RS-256",
              "total_chunks": total, "received_sha256": received_hash(parts)}
    if not missing:
        result["sha256"] = hashlib.sha256(b"".join(parts[i] for i in range(total))).hexdigest()
    return result
