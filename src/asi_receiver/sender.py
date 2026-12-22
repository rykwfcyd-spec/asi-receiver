"""Offline v6 contact planner. No network, signing, ledger writes or execution."""
import argparse
import hashlib
import json
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from . import codec, crypto


def slot(source, start, index):
    if start < date(2026, 12, 7) or index < 0:
        raise ValueError("outside observation schedule")
    if source not in ("drand", "nqsn", "nist"):
        raise ValueError("unknown source")
    short = source == "drand"
    day, pos = divmod(index, 4 if short else 1)
    t = datetime(start.year, start.month, start.day, tzinfo=timezone.utc)
    t += timedelta(days=day, hours=6 * pos if short else 16, minutes=17 if short else 0)
    item = {"source": source, "utc": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "field": "randomness" if short else "localRandomValue",
            "profile": "RS-256" if short else "RS-512"}
    if short:
        item["round"] = 1 + (int(t.timestamp()) - crypto.DRAND_GENESIS) // crypto.DRAND_PERIOD
    return item


def encode(item, kind, payload):
    wire = codec.encode_frame(item["profile"], kind, payload)
    codec.decode_frame(item["profile"], wire)
    return dict(item, wire_hex=wire.hex(), frame_sha256=hashlib.sha256(wire).hexdigest())


def contact(start, prefix):
    """Commit on NQSN to the first quicknet slot four calendar days later."""
    if len(prefix) != 11:
        raise ValueError("expected exactly 11 prediction bytes")
    target = slot("drand", start + timedelta(days=4), 0)
    minute = codec.iso_to_epoch_min(target["utc"])
    payload = bytes([0, 0, 3]) + minute.to_bytes(4, "big") + prefix
    return {"target": target, "frames": [
        encode(slot("nqsn", start, 0), codec.FORESIGHT_COMMIT, payload)]}


def plan(start, source, sid, data, ack=None, resume=False):
    short = source == "drand"
    size, width, limit = (3, 1, 255) if short else (12, 2, 4096)
    if not 0 <= sid < 256 ** width or not 1 <= len(data) <= size * limit:
        raise ValueError("stream ID or data length outside profile")
    kind = codec.STREAM_CHUNK_SHORT if short else codec.STREAM_CHUNK
    count = (len(data) + size - 1) // size
    digest = hashlib.sha256(data).hexdigest()
    status = (ack or {}).get("stream_status", {}).get(str(sid))
    if status is not None and not resume:
        raise ValueError("stream ID occupied")
    indices = list(range(count))
    if resume:
        if not status or status["status"] == "conflict" or status["total_chunks"] != count:
            raise ValueError("unknown or incompatible stream")
        if status["profile"] != slot(source, start, 0)["profile"]:
            raise ValueError("profile mismatch")
        indices = status["missing"]
        if indices != sorted(set(indices)) or any(type(i) is not int or not 0 <= i < count for i in indices):
            raise ValueError("invalid missing indices")
        if not indices and status.get("sha256") != digest:
            raise ValueError("completed message differs")
        missing = set(indices)
        if status.get("received_sha256") != codec.received_hash({
                i: data[i*size:(i+1)*size] for i in range(count) if i not in missing}):
            raise ValueError("received chunks differ")
    frames = []
    for offset, i in enumerate(indices):
        header = b"".join(n.to_bytes(width, "big") for n in (sid, i, count))
        frame = encode(slot(source, start, offset), kind, header + data[i*size:(i+1)*size])
        frames.append(dict(frame, chunk_idx=i))
    return {"stream_id": sid, "sha256": digest, "frames": frames}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="cmd", required=True)
    proof = commands.add_parser("contact")
    proof.add_argument("start", type=date.fromisoformat)
    proof.add_argument("prefix", type=bytes.fromhex)
    stream = commands.add_parser("stream")
    stream.add_argument("start", type=date.fromisoformat)
    stream.add_argument("source", choices=["nqsn", "nist", "drand"])
    stream.add_argument("sid", type=int)
    stream.add_argument("file", type=Path)
    stream.add_argument("--ack", type=Path, default=Path("state/ACK.json"))
    stream.add_argument("--resume", action="store_true")
    a = parser.parse_args()
    try:
        if a.cmd == "contact":
            result = contact(a.start, a.prefix)
        else:
            ack = json.loads(a.ack.read_text(encoding="utf-8"))
            if "stream_status" not in ack:
                if ack.get("acknowledged_frame_sha256") != []:
                    parser.error("refresh ACK with a receiver cycle first")
            with a.file.open("rb") as f:
                result = plan(a.start, a.source, a.sid, f.read(49153), ack, a.resume)
    except (ValueError, KeyError, OSError, OverflowError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
