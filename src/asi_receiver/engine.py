"""ASI Receiver v6 — deterministic state-machine engine & ledger orchestrator.

Implements, per SPEC.md:

* Slot lifecycle ``PENDING -> VERIFIED | EXPIRED_MISSING`` with the
  ``D+2T00:00:00Z`` hard deadline for UTC-day ``D`` anchors.  Transient fetch
  failures before the hard deadline leave the slot ``PENDING``; the
  ``EXPIRED_MISSING`` record is written only at/after the deadline.
* Plane 1 — e-value monitors fed in strict chronological order via
  :mod:`asi_receiver.evalue`.
* Plane 2 — RS frame decoding (RS-512 for NQSN/NIST, RS-256 for drand),
  frame/ stream/ key artifact reassembly.
* Plane 3 — immediate RFC 3161 foresight-commit stamping, maturity retry
  window (``target + 72h``), pre-issuance + 11-byte prediction check, and
  3-part key promotion to ``foresight_verified``.
* Non-circular ledger: ``data_merkle_root`` over ``archive/**``,
  ``signals/**`` and ``state/EVALUES.json`` only (never ``state/ACK.json``),
  then ``ledger/YYYY-MM-DD/merkle-NNN.json`` and the mutable ``state/ACK.json``.

All network fetchers, the TSA requester and the clock are injectable, so
``tests/test_engine.py`` can drive every transition offline and
deterministically.

Inert payloads: decoded frame fields are serialized as hex/base64 only and
never executed.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import codec, crypto, evalue, rs, tsa
from .ingest import (
    IngestError,
    TransientFetchError,
    PermanentFetchError,
    fetch_drand_round,
    fetch_nist_time,
    fetch_nqsn_anchor,
    fetch_nqsn_time,
)

SCHEMA = "asi-receiver.v6"

# drand quicknet parameters (chain hash per trust/roots.json)
DRAND_GENESIS = crypto.DRAND_GENESIS  # 1692803367 (2023-08-23T15:09:27Z)
DRAND_PERIOD = crypto.DRAND_PERIOD    # 3 seconds

NQSN_HOST = "quantum-entropy.sg"

#: frame types that carry a payload worth reassembling
_CHUNK_TYPES = (codec.STREAM_CHUNK, codec.STREAM_CHUNK_SHORT)
_KEY_TYPES = (codec.KEY_REGISTER,)

FORESIGHT_RETRY_WINDOW = timedelta(hours=72)


class EngineError(Exception):
    """Raised on append-only violations or internally inconsistent state."""


def _utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def iso_z(dt: datetime) -> str:
    """Millisecond-precision UTC ISO-8601 with trailing ``Z``."""
    dt = _utc(dt)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


def _parse_iso(iso: str) -> datetime:
    t = iso.strip()
    if t.endswith("Z"):
        t = t[:-1] + "+00:00"
    return _utc(datetime.fromisoformat(t))


class ReceiverEngine:
    """One deterministic ingestion / detection / ledger cycle engine."""

    def __init__(
        self,
        repo_root,
        *,
        now_fn=None,
        use_tsa: bool = True,
        tsa_requester=None,
        tsa_cas: list[bytes] | None = None,
        tsa_extra_certs: list[bytes] | None = None,
        nqsn_fetch=None,
        nqsn_time_fetch=None,
        nist_fetch=None,
        drand_fetch=None,
        lookback_days: int = 1,
        process_nist: bool = True,
        process_drand: bool = True,
    ):
        self.root = Path(repo_root)
        self.now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self._live_clock = now_fn is None and nqsn_fetch is None and nist_fetch is None
        self.use_tsa = use_tsa
        self.tsa_cas = tsa_cas if tsa_cas is not None else tsa.load_trusted_tsa_cas(self.root)
        self.tsa_extra_certs = (
            tsa_extra_certs if tsa_extra_certs is not None else tsa.load_extra_tsa_certs(self.root)
        )
        self.tsa_requester = tsa_requester or (lambda digest: tsa.request_tsa(digest, trusted_ca_pems=self.tsa_cas, extra_certs_pem=self.tsa_extra_certs))
        self.nqsn_fetch = nqsn_fetch or fetch_nqsn_anchor
        self.nqsn_time_fetch = nqsn_time_fetch or fetch_nqsn_time
        self.nist_fetch = nist_fetch or fetch_nist_time
        self.drand_fetch = drand_fetch or fetch_drand_round
        self.lookback_days = max(0, int(lookback_days))
        self.process_nist = process_nist
        self.process_drand = process_drand
        self._log_lines: list[dict] = []

    # ------------------------------------------------------------------ paths
    def _p(self, *parts) -> Path:
        return self.root.joinpath(*parts)

    # ------------------------------------------------------------------- log
    def _log(self, level: str, event: str, **fields) -> dict:
        rec = {"level": level, "event": event}
        rec.update(fields)
        self._log_lines.append(rec)
        return rec

    # -------------------------------------------------------------- JSON I/O
    @staticmethod
    def _read_json(path: Path):
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)

    @staticmethod
    def _dump(obj) -> str:
        return json.dumps(obj, sort_keys=True, indent=1) + "\n"

    def _write_new(self, path: Path, obj) -> bool:
        """Append-only write.

        Creates the file.  Re-writing identical bytes is a no-op; writing
        *different* bytes over an existing file is an append-only violation
        and raises :class:`EngineError`.
        """
        path.parent.mkdir(parents=True, exist_ok=True)
        data = self._dump(obj)
        if path.exists():
            if path.read_text(encoding="utf-8") == data:
                return False
            raise EngineError(
                f"append-only violation: {path} already exists with different content"
            )
        path.write_text(data, encoding="utf-8")
        return True

    def _write_mutable(self, path: Path, obj) -> None:
        """Write a file that is explicitly mutable (state/ACK.json,
        state/EVALUES.json, not-yet-resolved foresight records, key records
        before promotion)."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self._dump(obj), encoding="utf-8")

    # ------------------------------------------------------- pulse randomness
    @staticmethod
    def _pulse_randomness(source: str, pulse: dict) -> bytes:
        if source == "drand":
            hx = pulse.get("randomness")
            if not isinstance(hx, str) or len(hx) != 64:
                raise EngineError(f"drand randomness invalid: {hx!r}")
            return bytes.fromhex(hx)
        hx = pulse.get("localRandomValue")
        if not isinstance(hx, str) or len(hx) != 128:
            raise EngineError(f"beacon randomness invalid: {hx!r}")
        return bytes.fromhex(hx)

    # =========================================================== slot layer
    # ---------------------------------------------------------- NQSN day slot
    def nqsn_slot_path(self, day) -> Path:
        return self._p("archive", "nqsn", f"{day.isoformat()}.json")

    def nqsn_expired_path(self, day) -> Path:
        return self._p("archive", "nqsn",
                       f"{day.isoformat()}-EXPIRED_MISSING.json")

    @staticmethod
    def nqsn_hard_deadline(day) -> datetime:
        """Hard deadline for UTC day ``D`` (anchor ``D 16:00:00.000Z``):
        ``D+2T00:00:00Z``."""
        return datetime(day.year, day.month, day.day,
                        tzinfo=timezone.utc) + timedelta(days=2)

    def process_nqsn_day(self, day, now: datetime) -> dict:
        """Drive the slot lifecycle for one NQSN UTC day.

        Returns ``{"day", "status", "file"?}`` where status is one of
        ``VERIFIED`` / ``EXPIRED_MISSING`` / ``PENDING``.  Terminal records
        are never overwritten; pre-deadline transient errors leave the slot
        ``PENDING`` without writing anything.
        """
        now = _utc(now)
        vpath, epath = self.nqsn_slot_path(day), self.nqsn_expired_path(day)
        if vpath.exists():
            rec = self._read_json(vpath)
            return {"day": day.isoformat(), "status": rec.get("status"),
                    "file": str(vpath.relative_to(self.root))}
        if epath.exists():
            return {"day": day.isoformat(), "status": "EXPIRED_MISSING",
                    "file": str(epath.relative_to(self.root))}

        deadline = self.nqsn_hard_deadline(day)
        anchor = datetime(day.year, day.month, day.day, 16, tzinfo=timezone.utc)
        if now < anchor:
            return {"day": day.isoformat(), "status": "PENDING", "reason": "not_issued"}
        if now >= deadline:
            self._write_new(epath, {"schema": f"{SCHEMA}/archive", "source": "nqsn",
                "day": day.isoformat(), "status": "EXPIRED_MISSING",
                "hard_deadline": iso_z(deadline), "expired_utc": iso_z(now),
                "reason": "registration_window_closed"})
            return {"day": day.isoformat(), "status": "EXPIRED_MISSING", "file": str(epath.relative_to(self.root))}
        fetch_error = None
        res = None
        try:
            res = self.nqsn_fetch(day)
        except (TransientFetchError, PermanentFetchError, IngestError) as exc:
            fetch_error = exc
            self._log("warning" if isinstance(exc, TransientFetchError) else "error",
                      "nqsn_fetch_failed", day=day.isoformat(),
                      error=str(exc), transient=isinstance(exc, TransientFetchError))

        now = max(now, _utc(self.now_fn())) if self._live_clock else now
        if now < deadline and res is not None:
            if res.get("verified") and not self._source_key_pinned("nqsn", res):
                self._log(
                    "error",
                    "nqsn_untrusted_certificate",
                    day=day.isoformat(),
                    certificate_id=(res.get("pulse") or {}).get("certificateId"),
                )
                res = None
            elif not res.get("verified"):
                self._log(
                    "warning",
                    "nqsn_pulse_unverified",
                    day=day.isoformat(),
                    verification=res.get("verification"),
                    pair_check=res.get("pair_check"),
                )
        if now < deadline and res is not None and res.get("verified"):
            rec = {
                "schema": f"{SCHEMA}/archive",
                "source": "nqsn",
                "status": "VERIFIED",
                "day": day.isoformat(),
                "anchor_timeStamp": res.get("anchor_timeStamp"),
                "day_hops": res.get("day_hops"),
                "pulse": res["pulse"],
                "previous": res.get("previous"),
                "certificate_pem": res.get("certificate_pem"),
                "previous_certificate_pem": res.get("previous_certificate_pem"),
                "verification": res.get("verification"),
                "pair_check": res.get("pair_check"),
                "fetched_utc": iso_z(now),
            }
            self._write_new(vpath, rec)
            return {"day": day.isoformat(), "status": "VERIFIED",
                    "file": str(vpath.relative_to(self.root))}

        # Not verified (fetch error or unverified response).
        if now < deadline:
            # Transient or incomplete before the hard deadline -> stay PENDING.
            out = {"day": day.isoformat(), "status": "PENDING",
                   "reason": "fetch_error" if fetch_error else "unverified"}
            if fetch_error is not None:
                out["detail"] = str(fetch_error)
            elif res is not None:
                reason = (res.get("verification") or {}).get("reason")
                if reason:
                    out["detail"] = reason
            return out

        rec = {
            "schema": f"{SCHEMA}/archive",
            "source": "nqsn",
            "status": "EXPIRED_MISSING",
            "day": day.isoformat(),
            "hard_deadline": iso_z(deadline),
            "reason": ("fetch_error_permanent" if isinstance(fetch_error, PermanentFetchError)
                       else "fetch_error_transient_after_deadline" if fetch_error
                       else "unverified_after_deadline"),
            "expired_utc": iso_z(now),
        }
        self._write_new(epath, rec)
        return {"day": day.isoformat(), "status": "EXPIRED_MISSING",
                "file": str(epath.relative_to(self.root))}

    # ---------------------------------------------------------- NIST day slot
    def nist_slot_path(self, day) -> Path:
        return self._p("archive", "nist", f"{day.isoformat()}.json")

    def nist_expired_path(self, day) -> Path:
        return self._p("archive", "nist",
                       f"{day.isoformat()}-EXPIRED_MISSING.json")

    def process_nist_day(self, day, now: datetime) -> dict:
        """Drive PENDING -> VERIFIED | EXPIRED_MISSING for one NIST 16:00Z anchor."""
        now = _utc(now)
        vpath, epath = self.nist_slot_path(day), self.nist_expired_path(day)
        if vpath.exists():
            rec = self._read_json(vpath)
            return {"day": day.isoformat(), "status": rec.get("status"),
                    "file": str(vpath.relative_to(self.root))}
        if epath.exists():
            return {"day": day.isoformat(), "status": "EXPIRED_MISSING",
                    "file": str(epath.relative_to(self.root))}

        deadline = self.nqsn_hard_deadline(day)
        target_iso = f"{day.isoformat()}T16:00:00.000Z"
        if now < _parse_iso(target_iso):
            return {"day": day.isoformat(), "status": "PENDING", "reason": "not_issued"}
        if now >= deadline:
            self._write_new(epath, {"schema": f"{SCHEMA}/archive", "source": "nist",
                "day": day.isoformat(), "status": "EXPIRED_MISSING", "anchor_timeStamp": target_iso,
                "hard_deadline": iso_z(deadline), "expired_utc": iso_z(now),
                "reason": "registration_window_closed"})
            return {"day": day.isoformat(), "status": "EXPIRED_MISSING", "file": str(epath.relative_to(self.root))}
        fetch_error = None
        res = None
        try:
            res = self.nist_fetch(target_iso)
        except (TransientFetchError, PermanentFetchError, IngestError) as exc:
            fetch_error = exc
            self._log("warning" if isinstance(exc, TransientFetchError) else "error",
                      "nist_fetch_failed", day=day.isoformat(),
                      error=str(exc), transient=isinstance(exc, TransientFetchError))

        now = max(now, _utc(self.now_fn())) if self._live_clock else now
        if now < deadline and res is not None:
            if res.get("verified"):
                pulse = res["pulse"]
                if _parse_iso(pulse["timeStamp"]) != _parse_iso(target_iso):
                    self._log(
                        "warning",
                        "nist_timestamp_mismatch",
                        day=day.isoformat(),
                        got=pulse.get("timeStamp"),
                        expected=target_iso,
                    )
                    res = None
                elif not self._source_key_pinned("nist", res):
                    self._log(
                        "error",
                        "nist_untrusted_certificate",
                        day=day.isoformat(),
                        certificate_id=pulse.get("certificateId"),
                    )
                    res = None
                else:
                    rec = {
                        "schema": f"{SCHEMA}/archive",
                        "source": "nist",
                        "status": "VERIFIED",
                        "day": day.isoformat(),
                        "anchor_timeStamp": target_iso,
                        "pulse": pulse,
                        "previous": res.get("previous"),
                        "certificate_pem": res.get("certificate_pem"),
                        "previous_certificate_pem": res.get("previous_certificate_pem"),
                        "verification": res.get("verification"),
                        "pair_check": res.get("pair_check"),
                        "fetched_utc": iso_z(now),
                    }
                    self._write_new(vpath, rec)
                    return {"day": day.isoformat(), "status": "VERIFIED",
                            "file": str(vpath.relative_to(self.root))}
            else:
                self._log(
                    "warning",
                    "nist_pulse_unverified",
                    day=day.isoformat(),
                    verification=res.get("verification"),
                    pair_check=res.get("pair_check"),
                )

        if now < deadline:
            out = {"day": day.isoformat(), "status": "PENDING",
                   "reason": "fetch_error" if fetch_error else "unverified"}
            if fetch_error is not None:
                out["detail"] = str(fetch_error)
            elif res is not None:
                reason = (res.get("verification") or {}).get("reason")
                if reason:
                    out["detail"] = reason
            return out

        rec = {
            "schema": f"{SCHEMA}/archive",
            "source": "nist",
            "status": "EXPIRED_MISSING",
            "day": day.isoformat(),
            "anchor_timeStamp": target_iso,
            "hard_deadline": iso_z(deadline),
            "reason": ("fetch_error_permanent" if isinstance(fetch_error, PermanentFetchError)
                       else "fetch_error_transient_after_deadline" if fetch_error
                       else "unverified_after_deadline"),
            "expired_utc": iso_z(now),
        }
        self._write_new(epath, rec)
        return {"day": day.isoformat(), "status": "EXPIRED_MISSING",
                "file": str(epath.relative_to(self.root))}

    # -------------------------------------------------------- drand latest
    def drand_path(self, round_num: int) -> Path:
        return self._p("archive", "drand", f"round-{round_num}.json")

    def process_drand_latest(self, now: datetime) -> dict:
        now = _utc(now)
        try:
            res = self.drand_fetch(None)
        except (TransientFetchError, PermanentFetchError) as exc:
            self._log("warning", "drand_fetch_failed", error=str(exc),
                      transient=isinstance(exc, TransientFetchError))
            return {"status": "PENDING", "reason": "fetch_error"}
        if not res.get("verified"):
            self._log("warning", "drand_unverified",
                      verification=res.get("verification"))
            return {"status": "PENDING", "reason": "unverified"}
        pulse = res["pulse"]
        rnd = int(pulse["round"])
        path = self.drand_path(rnd)
        if path.exists():
            existing = self._read_json(path)
            return {"status": "VERIFIED", "round": rnd,
                    "file": str(path.relative_to(self.root)), "pulse": existing["pulse"]}
        rec = {
            "schema": f"{SCHEMA}/archive",
            "source": "drand",
            "status": "VERIFIED",
            "round": rnd,
            "pulse": pulse,
            "verification": res.get("verification"),
            "host": res.get("host"),
            "fetched_utc": iso_z(now),
        }
        self._write_new(path, rec)
        return {"status": "VERIFIED", "round": rnd,
                "file": str(path.relative_to(self.root)), "pulse": pulse}

    # ============================================================ Plane 1
    def process_drand_fixed(self, rnd, slot, now):
        missing = self._p("archive","drand",f"round-{rnd}-EXPIRED_MISSING.json")
        deadline = slot + timedelta(days=1)
        if now < slot:
            return {"status":"PENDING","round":rnd}
        if now >= deadline:
            self._write_new(missing, {"schema":f"{SCHEMA}/archive", "source":"drand",
                "round":rnd, "status":"EXPIRED_MISSING", "hard_deadline":iso_z(deadline),
                "expired_utc":iso_z(now), "reason":"registration_window_closed"})
            return {"status":"EXPIRED_MISSING","round":rnd}
        try:
            res = self.drand_fetch(rnd)
            pulse = res["pulse"]
            if not res.get("verified") or pulse["round"] != rnd or not crypto.verify_drand_pulse(pulse, expected_round=rnd).get("verified"):
                raise ValueError("invalid fixed drand pulse")
            now = max(now, _utc(self.now_fn())) if self._live_clock else now
            if now >= deadline:
                return self.process_drand_fixed(rnd,slot,now)
        except Exception as exc:
            self._log("warning","drand_slot_pending", round=rnd, error=str(exc))
            return {"status":"PENDING","round":rnd}
        path = self.drand_path(rnd)
        self._write_new(path, {"schema":f"{SCHEMA}/archive","source":"drand",
            "status":"VERIFIED","round":rnd,"pulse":pulse,"verification":res.get("verification"),
            "fetched_utc":iso_z(now)})
        return {"status":"VERIFIED","round":rnd,"pulse":pulse}

    def _load_monitor(self) -> evalue.GlobalMonitor:
        path = self._p("state", "EVALUES.json")
        if path.exists():
            return evalue.GlobalMonitor.from_dict(self._read_json(path))
        return evalue.GlobalMonitor()

    def feed_evalues(self, observations: list[tuple]) -> evalue.GlobalMonitor:
        """Feed ``(ts, priority, stream, s, missing)`` tuples in strict
        chronological order per stream.  Non-increasing timestamps for a given
        stream are skipped.  Writes ``state/EVALUES.json`` when anything was fed."""
        mon = self._load_monitor()
        fed = 0
        for ts, prio, name, s, missing in sorted(observations,
                                                 key=lambda o: (o[0], o[1], o[2])):
            ts = _utc(ts)
            stream_last = mon.streams[name].last_processed_ts
            if stream_last is not None and ts <= stream_last:
                self._log("warning", "evalue_skip_nonchronological",
                          stream=name, ts=iso_z(ts), last=iso_z(stream_last))
                continue
            if missing:
                mon.observe(name, ts, s=None, missing=True)
            else:
                mon.observe(name, ts, s=s)
            fed += 1
        if fed:
            self._write_mutable(self._p("state", "EVALUES.json"), mon.to_dict())
        return mon

    # ============================================================ Plane 2
    @staticmethod
    def _frame_fields(out: dict) -> dict:
        fields = {}
        for key, val in out.items():
            if isinstance(val, (bytes, bytearray)):
                fields[key] = bytes(val).hex()
            elif isinstance(val, (int, str, bool)) or val is None:
                fields[key] = val
            else:
                fields[key] = str(val)
        return fields

    def decode_pulse_frames(self, source: str, pulse_id, wire: bytes,
                            profile: str, now: datetime) -> dict | None:
        """Decode one verified pulse's randomness as an RS frame and store the
        accepted frame record under ``signals/frames/`` (append-only)."""
        path = self._p("signals", "frames", f"{source}-{pulse_id}.json")
        rejection = self._p("signals","rejections", f"{source}-{pulse_id}.json")
        if path.exists():
            return self._read_json(path)
        if rejection.exists():
            return None
        try:
            out = codec.decode_frame(profile, wire)
        except (codec.CodecError, rs.RSDecodeError) as exc:
            self._log("info", "no_frame_in_pulse", source=source,
                      pulse_id=str(pulse_id), reason=str(exc))
            self._write_new(rejection, {"schema":f"{SCHEMA}/frame-rejection","source":source,"pulse_id":str(pulse_id),"profile":profile,"wire_sha256":sha256_hex(wire),"reason":str(exc)})
            return None
        rec = {
            "schema": f"{SCHEMA}/frame",
            "source": source,
            "pulse_id": pulse_id,
            "profile": profile,
            "frame_type": out["frame_type"],
            "type_name": out["type_name"],
            "wire_hex": wire.hex(),
            "num_corrected": out.get("num_corrected"),
            "fields": self._frame_fields(out),
            "frame_sha256": sha256_hex(wire),
            "decoded_utc": iso_z(now),
        }
        path = self._p("signals", "frames", f"{source}-{pulse_id}.json")
        if path.exists():
            return self._read_json(path)
        self._write_new(path, rec)
        return rec

    def _all_frame_records(self) -> list[tuple[Path, dict]]:
        fdir = self._p("signals", "frames")
        out = []
        if fdir.is_dir():
            for path in sorted(fdir.glob("*.json")):
                try:
                    out.append((path, self._read_json(path)))
                except (json.JSONDecodeError, OSError) as exc:
                    self._log("error", "frame_record_unreadable",
                              file=str(path), error=str(exc))
        return out

    @staticmethod
    def _reconstruct_chunk(rec: dict) -> dict:
        f = rec["fields"]
        return {
            "frame_type": rec["frame_type"],
            "stream_id": f["stream_id"],
            "chunk_idx": f["chunk_idx"],
            "total_chunks": f["total_chunks"],
            "data": bytes.fromhex(f["data"]),
        }

    @staticmethod
    def _reconstruct_key(rec: dict) -> dict:
        f = rec["fields"]
        return {
            "frame_type": rec["frame_type"],
            "key_id": f["key_id"],
            "alg": f["alg"],
            "part": f["part"],
            "key_part": bytes.fromhex(f["key_part"]),
        }

    def _stream_status(self):
        grouped = {}
        for _, rec in self._all_frame_records():
            if rec["frame_type"] in _CHUNK_TYPES:
                chunk = self._reconstruct_chunk(rec)
                grouped.setdefault(str(chunk["stream_id"]), []).append(chunk)
        return {sid: codec.stream_feedback(parts) for sid, parts in grouped.items()}

    def reassemble(self, now: datetime) -> dict:
        """Reassemble streams and 3-part keys from stored frame records.

        Terminal artifacts (``signals/streams/*``, ``signals/keys/*``) are
        append-only; existing files are never overwritten.
        """
        chunk_frames: dict[int, list[dict]] = {}
        key_frames: dict[int, list[dict]] = {}
        for path, rec in self._all_frame_records():
            if rec["frame_type"] in _CHUNK_TYPES:
                chunk_frames.setdefault(rec["fields"]["stream_id"], []).append(
                    self._reconstruct_chunk(rec))
            elif rec["frame_type"] in _KEY_TYPES:
                key_frames.setdefault(rec["fields"]["key_id"], []).append(
                    self._reconstruct_key(rec))

        streams_done = []
        for sid in sorted(chunk_frames):
            try:
                group = codec.assemble_stream(chunk_frames[sid])
            except codec.CodecError as exc:
                self._log("warning", "stream_assemble_error", stream_id=sid,
                          error=str(exc))
                continue
            if not group or not group.get("streams"):
                continue  # incomplete or conflicting -> wait for more chunks
            for stream in group["streams"]:
                path = self._p("signals", "streams",
                               f"{stream['stream_id']:02x}.json")
                if path.exists():
                    continue
                rec = {
                    "schema": f"{SCHEMA}/stream",
                    "stream_id": stream["stream_id"],
                    "total_chunks": stream["total_chunks"],
                    "data_hex": stream["data"].hex(),
                    "assembled_utc": iso_z(now),
                }
                if self._write_new(path, rec):
                    streams_done.append(rec["stream_id"])

        keys_done = []
        for kid in sorted(key_frames):
            try:
                key = codec.assemble_key(key_frames[kid])
            except codec.CodecError as exc:
                self._log("warning", "key_assemble_error", key_id=kid,
                          error=str(exc))
                continue
            if not key:
                continue  # incomplete or conflicting parts
            path = self._p("signals", "keys", f"{key['key_id']:04x}.json")
            if path.exists():
                continue  # already assembled or promoted (never overwrite)
            derived_kid = crypto.derive_key_id(key["alg"], bytes.fromhex(key["key_hex"]))
            rec = {
                "schema": f"{SCHEMA}/key",
                "key_id": key["key_id"],
                "key_id_binding_valid": (key["key_id"] == derived_kid),
                "derived_key_id": derived_kid,
                "alg": key["alg"],
                "alg_name": key["alg_name"],
                "key_hex": key["key_hex"],
                "status": "assembled",
                "assembled_utc": iso_z(now),
            }
            if self._write_new(path, rec):
                keys_done.append(key["key_id"])
        return {"streams": streams_done, "keys": keys_done}

    # ============================================================ Plane 3
    def _foresight_digest(self, key_id: int, target_source: int,
                          target_epoch_min: int, prediction_hex: str, key_sha256=None, frame_sha256=None) -> str:
        return sha256_hex(_canonical({
            "domain": "ASI6-FORESIGHT:", "key_sha256": key_sha256, "frame_sha256": frame_sha256,
            "key_id": key_id,
            "target_source": target_source,
            "target_epoch_min": target_epoch_min,
            "prediction_prefix": prediction_hex,
        }))

    def process_foresight_commit(self, rec: dict, now: datetime) -> dict:
        """On decoding a FORESIGHT_COMMIT frame: persist
        ``signals/foresight/{commit_id}.json`` immediately and (unless
        ``use_tsa=False``) request the RFC 3161 token.

        Returns the (possibly updated) foresight record.
        """
        now = _utc(now)
        fields = rec["fields"]
        key_id = int(fields["key_id"])
        target_source = int(fields["target_source"])
        target_epoch_min = int(fields["target_epoch_min"])
        prediction_hex = str(fields["prediction_prefix"]).lower()
        target_iso = codec.epoch_min_to_iso(target_epoch_min)
        commit_id = sha256_hex(bytes.fromhex(rec["wire_hex"]))[:16]
        key_sha256 = None
        key_path = self._p("signals", "keys", f"{key_id:04x}.json")
        if key_id and key_path.exists():
            key = self._read_json(key_path)
            if key.get("key_id_binding_valid") and crypto.derive_key_id(key["alg"], bytes.fromhex(key["key_hex"])) == key_id:
                key_sha256 = sha256_hex(b"ASI6-KEY:" + bytes([key["alg"]]) + bytes.fromhex(key["key_hex"]))
        digest_hex = self._foresight_digest(key_id, target_source,
                                            target_epoch_min, prediction_hex, key_sha256, rec["frame_sha256"])
        path = self._p("signals", "foresight", f"{commit_id}.json")
        if path.exists():
            existing = self._read_json(path)
            if existing.get("status") not in ("committed",):
                return existing  # resolved -> terminal, never touch again
            return existing  # committed records are idempotently refreshed below

        record = {
            "schema": f"{SCHEMA}/foresight",
            "commit_id": commit_id,
            "key_id": key_id,
            "target_source": target_source,
            "target_time_iso": target_iso,
            "prediction_prefix_hex": prediction_hex,
            "status": "committed",
            "frame_file": f"signals/frames/{rec['source']}-{rec['pulse_id']}.json",
            "frame_sha256": rec["frame_sha256"],
            "digest_sha256_hex": digest_hex,
            "key_sha256": key_sha256,
            "tsr": None,
            "tsr_file": None,
            "committed_utc": iso_z(now),
        }
        self._write_new(path, record)

        # Immediate TSA stamp (pre-issuance anchor for the target pulse).
        if self.use_tsa and (max(now,_utc(self.now_fn())) if self._live_clock else now) < _parse_iso(target_iso):
            record = self._stamp_foresight(record, now)
        return record

    def _stamp_foresight(self, record: dict, now: datetime) -> dict:
        tsr_path = self._p("signals", "foresight",
                           f"{record['commit_id']}.tsr")
        if tsr_path.exists():
            record["tsr_file"] = tsr_path.name
            der = self._read_tsr_der(record)
            if der is not None:
                try:
                    info = tsa.parse_tsr(der)
                    record["tsr"] = self._tsr_summary(info)
                except (ValueError, OSError) as exc:
                    self._log("error", "tsr_parse_failed",
                              commit_id=record["commit_id"], error=str(exc))
            self._write_mutable(self._p("signals", "foresight",
                                        f"{record['commit_id']}.json"), record)
            return record
        try:
            der = self.tsa_requester(bytes.fromhex(record["digest_sha256_hex"]))
        except Exception as exc:  # TSA unreachable -> retry on later cycles
            self._log("warning", "tsr_request_failed",
                      commit_id=record["commit_id"], error=str(exc))
            return record
        try:
            info = tsa.parse_tsr(der)
            proof = tsa.verify_pre_issuance(der, record["digest_sha256_hex"], record["target_time_iso"], trusted_ca_pems=self.tsa_cas, extra_certs_pem=self.tsa_extra_certs)
            if not proof["crypto_verified"] or not proof["digest_match"]:
                raise ValueError("invalid TSA cryptographic proof")
        except ValueError as exc:
            self._log("error", "tsr_parse_failed",
                      commit_id=record["commit_id"], error=str(exc))
            return record
        tsr_path.parent.mkdir(parents=True, exist_ok=True)
        tsr_path.write_bytes(der)
        record["tsr_file"] = tsr_path.name
        record["tsr"] = self._tsr_summary(info)
        self._write_mutable(self._p("signals", "foresight",
                                    f"{record['commit_id']}.json"), record)
        return record

    @staticmethod
    def _tsr_summary(info: dict) -> dict:
        gen = info.get("gen_time")
        return {
            "status": info.get("status"),
            "status_ok": info.get("status_ok"),
            "gen_time": gen.isoformat() if gen else None,
            "accuracy_sec": info.get("effective_accuracy_sec"),
            "message_imprint_hash_hex": info.get("message_imprint_hash_hex"),
        }

    def _read_tsr_der(self, record: dict) -> bytes | None:
        """Load the raw RFC 3161 TSA token DER."""
        tsr_path = self._p("signals", "foresight",
                           f"{record['commit_id']}.tsr")
        if tsr_path.exists():
            raw_bytes = tsr_path.read_bytes()
            if raw_bytes.startswith(b"\x30"):
                return raw_bytes
            try:
                obj = json.loads(raw_bytes.decode("utf-8"))
                import base64
                return base64.b64decode(obj["tsr_base64"])
            except (json.JSONDecodeError, KeyError, ValueError, UnicodeDecodeError):
                return None
        return None

    def resolve_foresight(self, record: dict, now: datetime) -> dict | None:
        """For matured commitments (``now >= target_time``): fetch the target
        beacon pulse, check ``tsa.verify_pre_issuance`` AND the 11-byte
        prediction, write the resolution, and promote the key.

        Returns ``None`` while the commitment is not yet mature, otherwise the
        resolution record (or ``{"status": "RETRY_PENDING"}``).
        """
        now = _utc(now)
        target = _parse_iso(record["target_time_iso"])
        if now < target:
            if self.use_tsa and not record.get("tsr_file"):
                self._stamp_foresight(record, now)
            return None
        res_path = self._p("signals", "foresight",
                           f"{record['commit_id']}-resolution.json")
        if res_path.exists():
            return self._read_json(res_path)

        deadline = target + FORESIGHT_RETRY_WINDOW
        if now >= deadline:
            return self._write_resolution(record, now, "EXPIRED_MISSING", reason="resolution_window_closed")
        tsr_info = None
        if record.get("tsr_file"):
            der = self._read_tsr_der(record)
            if der is not None:
                try:
                    tsr_info = tsa.parse_tsr(der)
                except ValueError as exc:
                    self._log("error", "tsr_parse_failed",
                              commit_id=record["commit_id"], error=str(exc))

        # Fetch the target pulse at the EXACT target_time_iso.
        target_source = int(record["target_source"])
        try:
            if target_source == 1:
                res = self.nqsn_time_fetch(record["target_time_iso"])
                source_key = "nqsn"
            elif target_source == 2:
                res = self.nist_fetch(record["target_time_iso"])
                source_key = "nist"
            elif target_source == 3:
                epoch_sec = int(target.timestamp())
                if epoch_sec < DRAND_GENESIS or (epoch_sec - DRAND_GENESIS) % DRAND_PERIOD != 0:
                    return self._write_resolution(
                        record, now, "invalid_target_time",
                        reason="target_time not aligned to drand 3s round grid",
                    )
                rnd = 1 + (epoch_sec - DRAND_GENESIS) // DRAND_PERIOD
                res = self.drand_fetch(rnd)
                source_key = "drand"
            else:
                raise EngineError(
                    f"unknown target_source {target_source} in foresight record")
        except (TransientFetchError, PermanentFetchError) as exc:
            self._log("warning", "foresight_target_fetch_failed",
                      commit_id=record["commit_id"], error=str(exc),
                      transient=isinstance(exc, TransientFetchError))
            if now < deadline:
                return {"status": "RETRY_PENDING",
                        "commit_id": record["commit_id"]}
            resolution = self._write_resolution(record, now, "EXPIRED_MISSING",
                                                reason="target_fetch_failed_after_window")
            return resolution

        if not res.get("verified"):
            self._log("warning", "foresight_target_unverified",
                      commit_id=record["commit_id"])
            if now < deadline:
                return {"status": "RETRY_PENDING",
                        "commit_id": record["commit_id"]}
            resolution = self._write_resolution(record, now, "EXPIRED_MISSING",
                                                reason="target_unverified_after_window")
            return resolution

        # Strict exact-timestamp check on the fetched target pulse (NEVER accept a different minute!)
        if source_key in ("nqsn", "nist"):
            actual_ts = _parse_iso(res["pulse"]["timeStamp"])
        else:
            actual_ts = _parse_iso(crypto.drand_time_for_round(int(res["pulse"]["round"])))
        if actual_ts != target:
            self._log("error", "foresight_target_timestamp_mismatch",
                      commit_id=record["commit_id"],
                      expected=iso_z(target), actual=iso_z(actual_ts))
            return self._write_resolution(
                record, now, "target_timestamp_mismatch",
                reason=f"fetched pulse time {iso_z(actual_ts)} != target {iso_z(target)}",
            )

        # Full cryptographic RFC 3161 CMS + CA chain + §2.4.2 pre-issuance check
        pre = None
        der = self._read_tsr_der(record) if record.get("tsr_file") else None
        if der is not None:
            pre = tsa.verify_pre_issuance(
                der,
                record["digest_sha256_hex"],
                record["target_time_iso"],
                trusted_ca_pems=self.tsa_cas,
                extra_certs_pem=self.tsa_extra_certs,
                require_crypto=True,
            )
        elif self.use_tsa and now < deadline:
            return {"status": "RETRY_PENDING", "commit_id": record["commit_id"]}

        try:
            randomness = self._verify_pulse_evidence(source_key, res, record["target_time_iso"])
        except Exception as exc:
            self._log("error", "target_evidence_invalid", error=str(exc))
            return self._write_resolution(record, now, "target_evidence_invalid", reason=str(exc))
        prefix_hex = randomness[:11].hex()
        prediction_match = prefix_hex == record["prediction_prefix_hex"].lower()

        if prediction_match and pre is not None and pre.get("verified") is True and pre.get("crypto_verified") is True:
            status = ("foresight_verified" if self._source_key_pinned(source_key, res)
                      else "prediction_matched_unpinned_source")
        elif prediction_match and pre is not None:
            status = "tsr_pre_issuance_failed"
        elif prediction_match:
            status = "prediction_matched_unverified_time"
        else:
            status = "prediction_mismatch"

        resolution = self._write_resolution(
            record, now, status,
            prediction_match=prediction_match, pre_issuance=pre,
            target={"source": source_key,
                    "pulse_id": res["pulse"].get("pulseIndex",
                                                res["pulse"].get("round")),
                    "randomness_prefix_hex": prefix_hex,
                    "evidence": res})

        # Mark the commit record resolved (single mutable transition).
        cpath = self._p("signals", "foresight", f"{record['commit_id']}.json")
        if cpath.exists():
            updated = self._read_json(cpath)
            updated["status"] = status
            updated["resolution_file"] = res_path.name
            self._write_mutable(cpath, updated)

        if status == "foresight_verified":
            self._promote_key(int(record["key_id"]), now, res_path.name)
        return resolution

    def _write_resolution(self, record: dict, now: datetime, status: str,
                          reason: str | None = None, **extra) -> dict:
        resolution = {
            "schema": f"{SCHEMA}/foresight-resolution",
            "commit_id": record["commit_id"],
            "key_id": record["key_id"],
            "status": status,
            "target_time_iso": record["target_time_iso"],
            "resolved_utc": iso_z(now),
        }
        if reason:
            resolution["reason"] = reason
        resolution.update(extra)
        path = self._p("signals", "foresight",
                       f"{record['commit_id']}-resolution.json")
        self._write_new(path, resolution)
        return resolution

    def _promote_key(self, key_id: int, now: datetime, resolution_file: str) -> bool:
        """Promote ``signals/keys/{key_id}.json`` to ``foresight_verified``
        only when all 3 parts are assembled without conflict (status
        ``assembled``) — the caller only invokes this for a
        ``foresight_verified`` commit with the same key_id."""
        path = self._p("signals", "keys", f"{key_id:04x}.json")
        if not path.exists():
            self._log("info", "key_not_assembled_yet", key_id=key_id)
            return False
        rec = self._read_json(path)
        if rec.get("status") == "foresight_verified":
            return False
        if rec.get("status") != "assembled":
            self._log("warning", "key_promotion_skipped", key_id=key_id,
                      status=rec.get("status"))
            return False
        resolution = self._read_json(self._p("signals", "foresight", resolution_file))
        commit = self._read_json(self._p("signals", "foresight", resolution["commit_id"] + ".json"))
        expected = sha256_hex(b"ASI6-KEY:" + bytes([rec["alg"]]) + bytes.fromhex(rec["key_hex"]))
        if (resolution.get("status") != "foresight_verified" or commit.get("key_id") != key_id
                or commit.get("key_sha256") != expected
                or crypto.derive_key_id(rec["alg"], bytes.fromhex(rec["key_hex"])) != key_id):
            return False
        rec["status"] = "foresight_verified"
        rec["promoted_utc"] = iso_z(now)
        rec["resolution_file"] = resolution_file
        self._write_mutable(path, rec)
        self._log("info", "key_promoted", key_id=key_id)
        return True

    def verify_key_ownership(self, key_id: int, signature_hex: str, now: datetime | None = None) -> bool:
        """Verify Ed25519 proof-of-possession over ASI6-POP || pubkey || commit_digest
        and promote a foresight_verified key to owner_authenticated."""
        now = _utc(now or self.now_fn())
        path = self._p("signals", "keys", f"{key_id:04x}.json")
        if not path.exists():
            return False
        rec = self._read_json(path)
        if rec.get("status") not in ("foresight_verified", "owner_authenticated"):
            return False
        if rec.get("alg") != 1:
            return False
        res_name = rec.get("resolution_file")
        if not res_name:
            return False
        commit_id = res_name.replace("-resolution.json", "")
        cpath = self._p("signals", "foresight", f"{commit_id}.json")
        if not cpath.exists():
            return False
        commit_rec = self._read_json(cpath)
        expected = sha256_hex(b"ASI6-KEY:" + bytes([rec["alg"]]) + bytes.fromhex(rec["key_hex"]))
        if commit_rec.get("key_sha256") != expected or commit_rec.get("key_id") != key_id:
            return False
        ok = crypto.verify_ed25519_pop(
            bytes.fromhex(rec["key_hex"]),
            commit_rec["digest_sha256_hex"],
            bytes.fromhex(signature_hex),
        )
        if not ok:
            return False
        rec["status"] = "owner_authenticated"
        rec["pop_signature_hex"] = signature_hex.lower()
        rec["pop_verified_utc"] = iso_z(now)
        self._write_mutable(path, rec)
        return True

    # ============================================== ledger, ACK, run cycle
    def _collect_archive_observations(self) -> list[tuple]:
        """Deterministically collect ALL Plane-1 observations (including EXPIRED_MISSING)
        across all 7 streams from archive/ in strict chronological order."""
        obs: list[tuple] = []
        nqsn_verified: dict = {}
        nqsn_missing: set = set()
        nist_verified: dict = {}
        nist_missing: set = set()

        ndir = self._p("archive", "nqsn")
        if ndir.is_dir():
            for p in sorted(ndir.glob("*.json")):
                rec = self._read_json(p)
                day_str = rec.get("day")
                if not day_str:
                    continue
                d = datetime.strptime(day_str, "%Y-%m-%d").date()
                if rec.get("status") == "VERIFIED":
                    nqsn_verified[d] = rec
                elif rec.get("status") == "EXPIRED_MISSING":
                    nqsn_missing.add(d)

        sdir = self._p("archive", "nist")
        if sdir.is_dir():
            for p in sorted(sdir.glob("*.json")):
                rec = self._read_json(p)
                day_str = rec.get("day")
                if not day_str:
                    continue
                d = datetime.strptime(day_str, "%Y-%m-%d").date()
                if rec.get("status") == "VERIFIED":
                    nist_verified[d] = rec
                elif rec.get("status") == "EXPIRED_MISSING":
                    nist_missing.add(d)

        all_days = sorted(set(nqsn_verified) | nqsn_missing | set(nist_verified) | nist_missing)
        cross_pending = False
        for d in all_days:
            ts = datetime(d.year, d.month, d.day, 16, tzinfo=timezone.utc)
            if d not in nqsn_verified and d not in nqsn_missing or d not in nist_verified and d not in nist_missing:
                cross_pending = True
            if d in nqsn_verified:
                rnd = self._pulse_randomness("nqsn", nqsn_verified[d]["pulse"])
                obs.append((ts, 0, "nqsn_marginal", evalue.matched_bits_from_bytes(rnd), False))
                for lag, name in ((1, "nqsn_lag_1d"), (2, "nqsn_lag_2d"), (7, "nqsn_lag_7d")):
                    prev_d = d - timedelta(days=lag)
                    if prev_d in nqsn_verified:
                        prev_rnd = self._pulse_randomness("nqsn", nqsn_verified[prev_d]["pulse"])
                        obs.append((ts, 2, name, evalue.matched_bits_from_hex(rnd.hex(), prev_rnd.hex()), False))
                    elif prev_d in nqsn_missing:
                        obs.append((ts, 2, name, None, True))
            elif d in nqsn_missing:
                obs.append((ts, 0, "nqsn_marginal", None, True))
                for lag, name in ((1, "nqsn_lag_1d"), (2, "nqsn_lag_2d"), (7, "nqsn_lag_7d")):
                    prev_d = d - timedelta(days=lag)
                    if prev_d in nqsn_verified or prev_d in nqsn_missing:
                        obs.append((ts, 2, name, None, True))

            if d in nist_verified:
                nrnd = self._pulse_randomness("nist", nist_verified[d]["pulse"])
                obs.append((ts, 0, "nist_marginal", evalue.matched_bits_from_bytes(nrnd), False))
            elif d in nist_missing:
                obs.append((ts, 0, "nist_marginal", None, True))

            if not cross_pending and d in nqsn_verified and d in nist_verified:
                q_rnd = self._pulse_randomness("nqsn", nqsn_verified[d]["pulse"])
                n_rnd = self._pulse_randomness("nist", nist_verified[d]["pulse"])
                obs.append((ts, 1, "nqsn_vs_nist", evalue.matched_bits_from_hex(q_rnd.hex(), n_rnd.hex()), False))
            elif not cross_pending and ((d in nqsn_missing and (d in nist_verified or d in nist_missing)) or (
                d in nist_missing and d in nqsn_verified
            )):
                obs.append((ts, 1, "nqsn_vs_nist", None, True))

        ddir = self._p("archive", "drand")
        if ddir.is_dir():
            for p in sorted(ddir.glob("round-*.json")):
                rec = self._read_json(p)
                if rec.get("status") == "EXPIRED_MISSING":
                    dts = _parse_iso(crypto.drand_time_for_round(int(rec["round"])))
                    obs.append((dts, 0, "drand_marginal", None, True))
                    continue
                if rec.get("status") != "VERIFIED":
                    continue
                pulse = rec["pulse"]
                dts = _parse_iso(crypto.drand_time_for_round(int(pulse["round"])))
                drnd = self._pulse_randomness("drand", pulse)
                obs.append((dts, 0, "drand_marginal", evalue.matched_bits_from_bytes(drnd), False))

        return obs

    def run_cycle(self, days: list | None = None, now: datetime | None = None,
                  commit: bool = False) -> dict:
        """Execute one deterministic ingestion / detection / ledger cycle."""
        now = _utc(now or self.now_fn())
        report: dict = {"run_utc": iso_z(now), "nqsn_slots": [],
                        "drand": None, "frames": [], "foresight_new": [],
                        "foresight_resolved": [], "streams": [], "keys": [],
                        "evalues": None, "ledger": None, "ack": None,
                        "commit": None}
        observations: list[tuple] = []
        new_frame_hashes: list[str] = []

        # --- 1. NQSN & NIST day slots (chronological) --------------------
        today = now.date()
        scheduled_run = days is None
        if scheduled_run:
            schedule_path = self._p("state", "SCHEDULE.json")
            if schedule_path.exists():
                start = datetime.strptime(self._read_json(schedule_path)["first_day"], "%Y-%m-%d").date()
            else:
                start = datetime.strptime("2026-12-07", "%Y-%m-%d").date()
                self._write_new(schedule_path, {"schema": f"{SCHEMA}/schedule", "first_day": start.isoformat(), "created_utc": iso_z(now)})
            if start > today:
                days = []
            days = [start + timedelta(days=i) for i in range((today-start).days+1)
                    if not self.nqsn_slot_path(start+timedelta(days=i)).exists()
                    and not self.nqsn_expired_path(start+timedelta(days=i)).exists()
                    or self.process_nist and not self.nist_slot_path(start+timedelta(days=i)).exists()
                    and not self.nist_expired_path(start+timedelta(days=i)).exists()]
            days = sorted(set(days + [today, today-timedelta(days=1)]) & set(start+timedelta(days=i) for i in range((today-start).days+1)))
        nqsn_random_by_day: dict = {}
        nist_random_by_day: dict = {}
        report["nist_slots"] = []
        nqsn_pending = nist_pending = False
        for day in sorted(set(days)):
            slot = ({"day": day.isoformat(), "status": "PENDING", "reason": "earlier_slot_pending"}
                    if nqsn_pending else self.process_nqsn_day(day, now))
            nqsn_pending = slot["status"] == "PENDING"
            report["nqsn_slots"].append(
                {k: v for k, v in slot.items() if k != "pulse"})
            if slot["status"] == "VERIFIED":
                rec = self._read_json(self.nqsn_slot_path(day))
                nqsn_random_by_day[day] = self._pulse_randomness("nqsn",
                                                                 rec["pulse"])
            if self.process_nist:
                nslot = ({"day": day.isoformat(), "status": "PENDING", "reason": "earlier_slot_pending"}
                         if nist_pending else self.process_nist_day(day, now))
                nist_pending = nslot["status"] == "PENDING"
                report["nist_slots"].append(
                    {k: v for k, v in nslot.items() if k != "pulse"})
                if nslot["status"] == "VERIFIED":
                    nrec = self._read_json(self.nist_slot_path(day))
                    nist_random_by_day[day] = self._pulse_randomness("nist",
                                                                     nrec["pulse"])

        # Production sampling uses fixed UTC slots, not whichever latest pulse
        # happens to be returned. Explicit days remain an offline test seam.
        drand_pulses = []
        if self.process_drand:
            slots = []
            if scheduled_run:
                for i in range(max(0, (today-start).days+1)):
                    d = start+timedelta(days=i)
                    for hour in (0,6,12,18):
                        t = datetime(d.year,d.month,d.day,hour,17,tzinfo=timezone.utc)
                        if t > now:
                            break
                        rnd = 1 + (int(t.timestamp())-DRAND_GENESIS)//DRAND_PERIOD
                        if self.drand_path(rnd).exists() or self._p("archive","drand",f"round-{rnd}-EXPIRED_MISSING.json").exists():
                            continue
                        slot = self.process_drand_fixed(rnd, t, now)
                        slots.append(slot)
                        if slot["status"] == "PENDING":
                            break
                    if slots and slots[-1]["status"] == "PENDING":
                        break
            else:
                slots = [self.process_drand_latest(now)]
            report["drand"] = [{k:v for k,v in slot.items() if k!="pulse"} for slot in slots]
            drand_pulses = [slot["pulse"] for slot in slots if slot["status"]=="VERIFIED"]

        # --- 3. Plane 2: decode archived pulses, including recovered terminal slots.
        for source, by_day in (("nqsn",nqsn_random_by_day),("nist",nist_random_by_day)):
            for path in self._p("archive",source).glob("*.json"):
                record = self._read_json(path)
                if record.get("status") == "VERIFIED":
                    d = datetime.strptime(record["day"],"%Y-%m-%d").date()
                    by_day[d] = self._pulse_randomness(source,record["pulse"])
        for day in sorted(set(nqsn_random_by_day) | set(nist_random_by_day)):
            if day in nqsn_random_by_day:
                wire = nqsn_random_by_day[day]
                rec = self.decode_pulse_frames("nqsn", day.isoformat(), wire,
                                               "RS-512", now)
                if rec:
                    new_frame_hashes.append(rec["frame_sha256"])
                    report["frames"].append({"source": "nqsn",
                                             "pulse_id": day.isoformat(),
                                             "type_name": rec["type_name"]})
            if day in nist_random_by_day:
                nwire = nist_random_by_day[day]
                nrec = self.decode_pulse_frames("nist", day.isoformat(), nwire,
                                                "RS-512", now)
                if nrec:
                    new_frame_hashes.append(nrec["frame_sha256"])
                    report["frames"].append({"source": "nist",
                                             "pulse_id": day.isoformat(),
                                             "type_name": nrec["type_name"]})
        drand_by_round = {p["round"]:p for p in drand_pulses}
        for path in self._p("archive","drand").glob("round-*.json"):
            record = self._read_json(path)
            if record.get("status") == "VERIFIED":
                drand_by_round[record["round"]] = record["pulse"]
        for drand_pulse in drand_by_round.values():
            wire = self._pulse_randomness("drand", drand_pulse)
            rec = self.decode_pulse_frames("drand", str(drand_pulse["round"]),
                                           wire, "RS-256", now)
            if rec:
                new_frame_hashes.append(rec["frame_sha256"])
                report["frames"].append({"source": "drand",
                                         "pulse_id": str(drand_pulse["round"]),
                                         "type_name": rec["type_name"]})

        # --- 4. Plane 1: all 7 streams from archive (incl. EXPIRED_MISSING)
        observations.extend(self._collect_archive_observations())

        # --- 5. Plane 2 reassembly (before foresight key promotion) ------
        reasm = self.reassemble(now)
        report["streams"] = reasm["streams"]
        report["keys"] = reasm["keys"]

        # Archive snapshot, never a per-run increment. The decoder maps above
        # deduplicate retries by source/day or round and exclude missing slots.
        counts = {"nqsn": len(nqsn_random_by_day), "nist": len(nist_random_by_day),
                  "drand": len(drand_by_round)}
        long_frames = counts["nqsn"] + counts["nist"]
        short_frames = counts["drand"]
        report["bit_budget"] = {
            "verified_slots": counts,
            "raw_bits": 512 * long_frames + 256 * short_frames,
            "stream_upper_bits": 96 * long_frames + 24 * short_frames,
            "assembled_bits": sum(
                8 * len(bytes.fromhex(self._read_json(path)["data_hex"]))
                for path in self._p("signals", "streams").glob("*.json")
            ),
        }

        # --- 6. Plane 3: foresight commits + resolutions -----------------
        fdir = self._p("signals", "foresight")
        commit_records: list[dict] = []
        if fdir.is_dir():
            for path in sorted(fdir.glob("*.json")):
                if path.name.endswith("-resolution.json"):
                    continue
                try:
                    rec = self._read_json(path)
                except (json.JSONDecodeError, OSError):
                    continue
                if rec.get("schema") != f"{SCHEMA}/foresight":
                    continue
                commit_records.append(rec)
        # New commits from frames decoded this cycle.
        for path, rec in self._all_frame_records():
            if rec["frame_type"] != codec.FORESIGHT_COMMIT:
                continue
            commit_id = sha256_hex(bytes.fromhex(rec["wire_hex"]))[:16]
            cpath = self._p("signals", "foresight", f"{commit_id}.json")
            if not cpath.exists():
                created = self.process_foresight_commit(rec, now)
                report["foresight_new"].append(created["commit_id"])
                commit_records.append(created)
        for rec in commit_records:
            resolution = self.resolve_foresight(rec, now)
            if resolution is None:
                continue  # not matured yet
            if resolution.get("status") == "RETRY_PENDING":
                continue
            report["foresight_resolved"].append(
                {"commit_id": resolution["commit_id"],
                 "status": resolution["status"]})
            if resolution.get("status") == "foresight_verified":
                self._promote_key(int(rec["key_id"]), now,
                                  f"{rec['commit_id']}-resolution.json")

        # --- 7. Plane 1: rebuild from finalized immutable archive, never trust cached sums.
        mon = evalue.GlobalMonitor()
        for ts, _priority, name, count, missing in sorted(observations, key=lambda o: (o[0], o[1], o[2])):
            mon.observe(name, ts, s=count, missing=missing)
        self._write_mutable(self._p("state", "EVALUES.json"), mon.to_dict())
        report["evalues"] = {"stream_e": {k: round(v, 6)
                                          for k, v in mon.stream_e.items()},
                             "global_e": round(mon.global_e, 6),
                             "alert": mon.alert}

        # --- 8. non-circular ledger + ACK --------------------------------
        root_info = tsa.compute_data_merkle_root(self.root)
        ledger_rec = self.write_ledger(now, root_info)
        report["ledger"] = {"file": ledger_rec["file"],
                            "data_merkle_root": root_info["data_merkle_root"],
                            "leaf_count": root_info["leaf_count"],
                            "tsr": ledger_rec.get("tsr") is not None}
        open_foresight = []
        for rec in commit_records:
            cpath = self._p("signals", "foresight", f"{rec['commit_id']}.json")
            if cpath.exists():
                cur = self._read_json(cpath)
                if (cur.get("status") == "committed"
                        and not (fdir / (cur["commit_id"] + "-resolution.json")).exists()):
                    open_foresight.append({
                        "commit_id": cur["commit_id"],
                        "key_id": cur["key_id"],
                        "target_time_iso": cur["target_time_iso"],
                    })
        key_statuses = {}
        kdir = self._p("signals", "keys")
        if kdir.is_dir():
            for path in sorted(kdir.glob("*.json")):
                try:
                    rec = self._read_json(path)
                    key_statuses[f"{rec['key_id']:04x}"] = rec.get("status")
                except (json.JSONDecodeError, OSError, KeyError):
                    continue
        ack_rec = self.write_ack(now, root_info, new_frame_hashes,
                                 key_statuses, open_foresight)
        report["ack"] = {"ack_seq": ack_rec["ack_seq"],
                         "data_merkle_root": ack_rec["data_merkle_root"]}

        # --- 9. run log (append-only JSONL) ------------------------------
        self._append_run_log(now, report)

        # --- 10. optional atomic git commit ------------------------------
        if commit:
            validation = self.verify()
            if not validation["ok"]:
                raise EngineError("refusing commit: " + "; ".join(validation["errors"]))
            report["commit"] = self.git_commit_all(now)
        return report

    # ------------------------------------------------------------ ledger/ACK
    def write_ledger(self, now: datetime, root_info: dict) -> dict:
        date = now.astimezone(timezone.utc).strftime("%Y-%m-%d")
        ldir = self._p("ledger", date)
        ldir.mkdir(parents=True, exist_ok=True)
        existing = sorted(ldir.glob("merkle-*.json"))
        seq = len(existing) + 1
        name = f"merkle-{seq:03d}.json"
        rec = {
            "schema": f"{SCHEMA}/merkle",
            "date": date,
            "seq": seq,
            "data_merkle_root": root_info["data_merkle_root"],
            "leaf_count": root_info["leaf_count"],
            "leaf_manifest": root_info["leaf_manifest"],
            "computed_utc": iso_z(now),
            "tsr": None,
        }
        if self.use_tsa:
            try:
                der = self.tsa_requester(bytes.fromhex(root_info["data_merkle_root"]))
                info = tsa.parse_tsr(der)
                check = tsa.verify_tsr_crypto(der, self.tsa_cas, self.tsa_extra_certs)
                if not check.get("crypto_verified") or info.get("message_imprint_hash_hex") != root_info["data_merkle_root"]:
                    raise ValueError("ledger TSA proof failed")
                import base64
                tsr_path = ldir / f"merkle-{seq:03d}.tsr"
                self._write_new(tsr_path, {
                    "schema": f"{SCHEMA}/tsr-raw",
                    "merkle": name,
                    "tsr_base64": base64.b64encode(der).decode("ascii"),
                })
                rec["tsr"] = self._tsr_summary(info)
            except Exception as exc:  # TSA unreachable -> ledger stays unsealed
                self._log("warning", "ledger_tsr_failed", error=str(exc))
        self._write_new(ldir / name, rec)
        rec["file"] = f"ledger/{date}/{name}"
        return rec

    def write_ack(self, now: datetime, root_info: dict,
                  frame_hashes: list[str], key_statuses: dict,
                  open_foresight: list) -> dict:
        path = self._p("state", "ACK.json")
        prev = {}
        if path.exists():
            try:
                prev = self._read_json(path)
            except (json.JSONDecodeError, OSError):
                prev = {}
        ack_seq = int(prev.get("ack_seq", 0)) + 1
        rec = {
            "schema": f"{SCHEMA}/ack",
            "ack_seq": ack_seq,
            "data_merkle_root": root_info["data_merkle_root"],
            "leaf_count": root_info["leaf_count"],
            "acknowledged_frame_sha256": list(frame_hashes),
            "key_statuses": key_statuses,
            "open_foresight": open_foresight,
            "stream_status": self._stream_status(),
            "updated_utc": iso_z(now),
        }
        self._write_mutable(path, rec)
        return rec

    def _append_run_log(self, now: datetime, report: dict) -> None:
        path = self._p("state", "RUNLOG.jsonl")
        path.parent.mkdir(parents=True, exist_ok=True)
        lines = [json.dumps(rec, sort_keys=True) for rec in self._log_lines]
        summary = {k: report[k] for k in
                   ("run_utc", "nqsn_slots", "nist_slots", "drand", "frames",
                    "foresight_new", "foresight_resolved", "streams", "keys",
                    "ledger", "ack", "bit_budget") if k in report}
        lines.append(json.dumps({"level": "info", "event": "run_cycle",
                                 "report": summary}, sort_keys=True))
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        self._log_lines = []

    def git_commit_all(self, now: datetime) -> dict:
        """Stage all data/state artifacts and create ONE atomic commit."""
        paths = ["archive", "signals", "state", "ledger"]
        existing = [p for p in paths if (self.root / p).exists()]
        if not existing:
            return {"committed": False, "reason": "nothing_to_stage"}
        subprocess.run(["git", "add", "--"] + existing, cwd=self.root,
                       check=True)
        diff = subprocess.run(["git", "diff", "--cached", "--quiet"],
                              cwd=self.root)
        if diff.returncode == 0:
            subprocess.run(["git", "reset", "--"] + existing, cwd=self.root,
                           check=False)
            return {"committed": False, "reason": "no_changes"}
        msg = f"asi-receiver: deterministic run {iso_z(now)}"
        subprocess.run(["git", "commit", "-m", msg], cwd=self.root, check=True)
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.root,
                              capture_output=True, text=True, check=True)
        return {"committed": True, "commit": head.stdout.strip()}

    # ============================================================ verify()
    def _trusted_cert_ids(self, source: str) -> frozenset[str]:
        return crypto.load_trusted_cert_ids(self.root).get(source, frozenset())

    def _source_key_pinned(self, source, evidence):
        if source == "drand":
            return True  # verify_drand_pulse uses compiled quicknet group key
        pins = self._trusted_cert_ids(source)
        if not pins:
            return False
        pulse, prev = evidence.get("pulse") or {}, evidence.get("previous") or {}
        p_id = (pulse.get("certificateId") or "").strip().lower()
        prev_id = (prev.get("certificateId") or "").strip().lower()
        return bool(p_id and prev_id and p_id in pins and prev_id in pins)

    def _verify_pulse_evidence(self, source, evidence, expected_time):
        pulse = evidence["pulse"]
        if source == "drand":
            if not crypto.verify_drand_pulse(pulse).get("verified"):
                raise EngineError("invalid drand BLS evidence")
            actual = _parse_iso(crypto.drand_time_for_round(pulse["round"]))
        elif source in ("nqsn", "nist"):
            host = NQSN_HOST if source == "nqsn" else "beacon.nist.gov"
            trusted_ids = self._trusted_cert_ids(source)
            cert = evidence.get("certificate_pem")
            prev = evidence.get("previous")
            if not cert or not prev:
                raise EngineError("missing signed pulse or predecessor evidence")
            if not crypto.verify_beacon20_pulse(pulse, cert, host, trusted_cert_ids=trusted_ids).get("verified"):
                raise EngineError("invalid pulse signature")
            prev_cert = evidence.get("previous_certificate_pem") or cert
            if not crypto.verify_beacon20_pulse(prev, prev_cert, host, trusted_cert_ids=trusted_ids).get("verified"):
                raise EngineError("invalid predecessor signature")
            if not all(crypto.verify_beacon20_pair(pulse, prev, host).values()):
                raise EngineError("invalid predecessor chain")
            actual = _parse_iso(pulse["timeStamp"])
        else:
            raise EngineError("unknown source")
        if actual != _parse_iso(expected_time):
            raise EngineError("pulse evidence timestamp mismatch")
        return self._pulse_randomness(source, pulse)

    def verify(self) -> dict:
        """Offline full-repo replay: re-verify archived pulses, frames,
        streams, keys, foresight TSA tokens and the data Merkle root.

        No network access is performed.
        """
        report: dict = {"ok": True, "checks": [], "errors": []}

        def check(name: str, fn):
            try:
                detail = fn()
                report["checks"].append({"name": name, "ok": True,
                                         "detail": detail})
            except Exception as exc:  # noqa: BLE001 - report, don't crash
                report["ok"] = False
                report["errors"].append(f"{name}: {exc}")
                report["checks"].append({"name": name, "ok": False,
                                         "detail": str(exc)})

        # -- archives ------------------------------------------------------
        def _check_archives():
            count = {"nqsn": 0, "nist": 0, "drand": 0}
            adir = self._p("archive")
            if not adir.is_dir():
                return count
            for path in sorted(adir.rglob("*.json")):
                if path.name.endswith("-EXPIRED_MISSING.json"):
                    continue
                rec = self._read_json(path)
                if rec.get("status") != "VERIFIED":
                    continue
                source = rec.get("source")
                pulse = rec.get("pulse")
                if not isinstance(pulse, dict):
                    raise EngineError(f"{path}: archive record without pulse")
                if source in ("nqsn", "nist"):
                    host = NQSN_HOST if source == "nqsn" else "beacon.nist.gov"
                    self._verify_pulse_evidence(source, rec, rec["day"] + "T16:00:00Z")
                    if not _parse_iso(rec["day"]+"T16:00:00Z") <= _parse_iso(rec["fetched_utc"]) < self.nqsn_hard_deadline(datetime.strptime(rec["day"], "%Y-%m-%d").date()):
                        raise EngineError("archive registration outside window")
                    cert = rec.get("certificate_pem")
                    if cert:
                        res = crypto.verify_beacon20_pulse(
                            pulse, cert, host, trusted_cert_ids=self._trusted_cert_ids(source)
                        )
                        if not res.get("verified"):
                            raise EngineError(f"{path}: {source} pulse signature re-verification failed")
                    prev = rec.get("previous")
                    if prev:
                        pair = crypto.verify_beacon20_pair(pulse, prev, host)
                        if not all(pair.values()):
                            raise EngineError(f"{path}: {source} pair/precommitment re-verification failed")
                elif source == "drand":
                    dres = crypto.verify_drand_pulse(pulse, expected_round=rec.get("round"))
                    if not dres.get("verified"):
                        raise EngineError(f"{path}: drand BLS12-381 re-verification failed")
                    if self._p("state","SCHEDULE.json").exists():
                        slot = _parse_iso(crypto.drand_time_for_round(pulse["round"]))
                        if slot.minute != 17 or slot.hour not in (0,6,12,18) or slot.second != 0 or not slot <= _parse_iso(rec["fetched_utc"]) < slot+timedelta(days=1):
                            raise EngineError("drand archive outside fixed slot/window")
                else:
                    raise EngineError(f"{path}: unknown source {source!r}")
                count[source if source in count else "nqsn"] += 1
            return count
        check("archives", _check_archives)

        # -- frames: re-decode every stored wire ---------------------------
        def _check_frames():
            n = 0
            for path, rec in self._all_frame_records():
                wire = bytes.fromhex(rec["wire_hex"])
                source = rec["source"]
                if source == "drand":
                    source_path = self.drand_path(int(rec["pulse_id"]))
                elif source in ("nqsn", "nist"):
                    d = datetime.strptime(str(rec["pulse_id"]), "%Y-%m-%d").date()
                    source_path = self.nqsn_slot_path(d) if source == "nqsn" else self.nist_slot_path(d)
                else:
                    raise EngineError("unknown frame source")
                evidence = self._read_json(source_path)
                if evidence.get("status") != "VERIFIED" or self._pulse_randomness(source, evidence["pulse"]) != wire:
                    raise EngineError("frame not derived from archived pulse")
                out = codec.decode_frame(rec["profile"], wire)
                if out["frame_type"] != rec["frame_type"]:
                    raise EngineError(f"{path}: frame type drift on re-decode")
                fields = self._frame_fields(out)
                if fields != rec["fields"]:
                    raise EngineError(f"{path}: frame fields drift on re-decode")
                if sha256_hex(wire) != rec["frame_sha256"]:
                    raise EngineError(f"{path}: frame sha256 drift")
                n += 1
            for path in sorted(self._p("archive").rglob("*.json")):
                record = self._read_json(path)
                if record.get("status") != "VERIFIED":
                    continue
                source = record["source"]
                pid = str(record["round"] if source=="drand" else record["day"])
                accepted = self._p("signals","frames",f"{source}-{pid}.json")
                rejected = self._p("signals","rejections",f"{source}-{pid}.json")
                if accepted.exists() == rejected.exists():
                    raise EngineError("missing or conflicting frame decision")
                if rejected.exists():
                    rej = self._read_json(rejected)
                    wire = self._pulse_randomness(source, record["pulse"])
                    profile = "RS-256" if source=="drand" else "RS-512"
                    if rej["wire_sha256"] != sha256_hex(wire) or rej["profile"] != profile:
                        raise EngineError("frame rejection evidence mismatch")
                    try:
                        codec.decode_frame(profile, wire)
                    except (codec.CodecError, rs.RSDecodeError):
                        pass
                    else:
                        raise EngineError("accepted wire falsely recorded as rejected")
            return {"frames": n}
        check("frames", _check_frames)

        # -- streams & keys: FULL reassembly from stored frames ------------
        def _check_streams_keys():
            chunk_frames: dict[int, list[dict]] = {}
            key_frames: dict[int, list[dict]] = {}
            for _p, rec in self._all_frame_records():
                if rec["frame_type"] in _CHUNK_TYPES:
                    chunk_frames.setdefault(rec["fields"]["stream_id"], []).append(
                        self._reconstruct_chunk(rec))
                elif rec["frame_type"] in _KEY_TYPES:
                    key_frames.setdefault(rec["fields"]["key_id"], []).append(
                        self._reconstruct_key(rec))

            for sid, chunks in chunk_frames.items():
                if codec.assemble_stream(chunks) and not self._p(
                        "signals", "streams", f"{sid:02x}.json").is_file():
                    raise EngineError(f"missing completed stream {sid}")
            streams = keys = 0
            sdir = self._p("signals", "streams")
            if sdir.is_dir():
                for path in sorted(sdir.glob("*.json")):
                    rec = self._read_json(path)
                    if rec.get("schema") != f"{SCHEMA}/stream":
                        continue
                    sid = rec["stream_id"]
                    rebuilt = codec.assemble_stream(chunk_frames.get(sid, []))
                    if not rebuilt or not rebuilt["streams"]:
                        raise EngineError(f"{path}: stream {sid} cannot be reassembled from frames")
                    if rebuilt["streams"][0]["data"].hex() != rec["data_hex"]:
                        raise EngineError(f"{path}: stream {sid} bytes drift from frames")
                    streams += 1

            kdir = self._p("signals", "keys")
            if kdir.is_dir():
                for path in sorted(kdir.glob("*.json")):
                    rec = self._read_json(path)
                    if rec.get("schema") != f"{SCHEMA}/key":
                        continue
                    if rec.get("status") not in ("assembled", "foresight_verified", "owner_authenticated"):
                        raise EngineError(f"{path}: invalid key status {rec.get('status')!r}")
                    kid = rec["key_id"]
                    rebuilt = codec.assemble_key(key_frames.get(kid, []))
                    if not rebuilt or rebuilt["key_hex"] != rec["key_hex"]:
                        raise EngineError(f"{path}: key {kid} cannot be reassembled from frames")
                    if rec.get("status") in ("foresight_verified", "owner_authenticated"):
                        res_name = rec.get("resolution_file")
                        rpath = self._p("signals", "foresight", res_name) if res_name else None
                        if not rpath or not rpath.exists():
                            raise EngineError(f"{path}: promoted key lacks resolution file")
                        rrec = self._read_json(rpath)
                        if rrec.get("status") != "foresight_verified" or rrec.get("key_id") != kid:
                            raise EngineError(f"{path}: promoted key resolution not foresight_verified")
                        parent = self._read_json(self._p("signals", "foresight", rrec["commit_id"]+".json"))
                        expected = sha256_hex(b"ASI6-KEY:" + bytes([rec["alg"]]) + bytes.fromhex(rec["key_hex"]))
                        if parent.get("key_sha256") != expected or crypto.derive_key_id(rec["alg"], bytes.fromhex(rec["key_hex"])) != kid:
                            raise EngineError("promoted key lacks full pre-issuance binding")
                    if rec.get("status") == "owner_authenticated":
                        cid = rec["resolution_file"].replace("-resolution.json", "")
                        crec = self._read_json(self._p("signals", "foresight", f"{cid}.json"))
                        if not crypto.verify_ed25519_pop(
                            bytes.fromhex(rec["key_hex"]),
                            crec["digest_sha256_hex"],
                            bytes.fromhex(rec["pop_signature_hex"]),
                        ):
                            raise EngineError(f"{path}: Ed25519 PoP signature invalid")
                    keys += 1
            return {"streams": streams, "keys": keys}
        check("streams_keys", _check_streams_keys)

        # -- foresight: FULL CMS signature + CA chain + §2.4.2 re-verify ---
        def _check_foresight():
            n_tsr = n_res = 0
            fdir = self._p("signals", "foresight")
            if not fdir.is_dir():
                return {"tokens": 0, "resolutions": 0}
            for path in sorted(fdir.glob("*.json")):
                if path.name.endswith("-resolution.json"):
                    rec = self._read_json(path)
                    if rec.get("schema") != f"{SCHEMA}/foresight-resolution":
                        continue
                    if rec.get("status") == "foresight_verified":
                        parent = self._read_json(fdir / (rec["commit_id"]+".json"))
                        if parent.get("status") != "foresight_verified" or parent["key_id"] != rec["key_id"] or parent["target_time_iso"] != rec["target_time_iso"]:
                            raise EngineError("resolution does not match commitment")
                        source = {1:"nqsn", 2:"nist", 3:"drand"}[parent["target_source"]]
                        evidence = rec["target"]["evidence"]
                        randomness = self._verify_pulse_evidence(source, evidence, parent["target_time_iso"])
                        if rec["target"].get("source") != source or rec["target"].get("randomness_prefix_hex") != randomness[:11].hex():
                            raise EngineError("resolution target metadata mismatch")
                        if not self._source_key_pinned(source, evidence):
                            raise EngineError("foresight target source key is unpinned")
                        if randomness[:11].hex() != parent["prediction_prefix_hex"]:
                            raise EngineError("foresight target prediction mismatch")
                        der = self._read_tsr_der(parent)
                        if der is None or not tsa.verify_pre_issuance(der, parent["digest_sha256_hex"], parent["target_time_iso"], trusted_ca_pems=self.tsa_cas, extra_certs_pem=self.tsa_extra_certs)["verified"]:
                            raise EngineError("foresight resolution lacks valid timestamp")
                    n_res += 1
                    continue
                rec = self._read_json(path)
                if rec.get("schema") != f"{SCHEMA}/foresight":
                    continue
                frame = self._read_json(self._p(*rec["frame_file"].split("/")))
                if frame.get("frame_sha256") != rec.get("frame_sha256") or frame.get("frame_type") != codec.FORESIGHT_COMMIT:
                    raise EngineError("foresight commitment missing source frame")
                ff = frame["fields"]
                if (ff["key_id"] != rec["key_id"] or ff["target_source"] != rec["target_source"]
                    or ff["prediction_prefix"] != rec["prediction_prefix_hex"]
                    or codec.epoch_min_to_iso(ff["target_epoch_min"]) != rec["target_time_iso"]):
                    raise EngineError("foresight commitment differs from source frame")
                digest = self._foresight_digest(
                    rec["key_id"], rec["target_source"],
                    int(codec.iso_to_epoch_min(rec["target_time_iso"])),
                    rec["prediction_prefix_hex"], rec.get("key_sha256"), rec.get("frame_sha256"))
                if digest != rec["digest_sha256_hex"]:
                    raise EngineError(f"{path}: digest drift")
                if rec.get("status") == "foresight_verified" and (not rec.get("tsr_file") or not (fdir / (rec["commit_id"]+"-resolution.json")).exists()):
                    raise EngineError("verified commitment missing evidence")
                if rec.get("tsr_file"):
                    der = self._read_tsr_der(rec)
                    if der is None:
                        raise EngineError(f"{path}: tsr_file listed but missing")
                    pre = tsa.verify_pre_issuance(
                        der,
                        rec["digest_sha256_hex"],
                        rec["target_time_iso"],
                        trusted_ca_pems=self.tsa_cas,
                        extra_certs_pem=self.tsa_extra_certs,
                        require_crypto=True,
                    )
                    if not pre["crypto_verified"]:
                        raise EngineError(f"{path}: TSA CMS cryptographic verification failed: {pre['crypto_detail']}")
                    if rec.get("status") == "foresight_verified" and not pre["verified"]:
                        raise EngineError(f"{path}: foresight_verified without valid pre-issuance TSA proof")
                    n_tsr += 1
            return {"tokens": n_tsr, "resolutions": n_res}
        check("foresight", _check_foresight)

        # -- e-values: FULL recomputation from archive/ --------------------
        def _check_evalues():
            path = self._p("state", "EVALUES.json")
            if not path.exists():
                return {"present": False}
            stored = evalue.GlobalMonitor.from_dict(self._read_json(path))
            rebuilt = evalue.GlobalMonitor()
            obs = self._collect_archive_observations()
            for ts, _prio, name, s, missing in sorted(obs, key=lambda o: (o[0], o[1], o[2])):
                if missing:
                    rebuilt.observe(name, ts, s=None, missing=True)
                else:
                    rebuilt.observe(name, ts, s=s)
            for name in evalue.STREAM_NAMES:
                diff = abs(stored.stream_e[name] - rebuilt.stream_e[name])
                if diff > 1e-6 * max(1.0, abs(rebuilt.stream_e[name])):
                    raise EngineError(
                        f"stream {name} drift: stored={stored.stream_e[name]} rebuilt={rebuilt.stream_e[name]}"
                    )
                if stored.streams[name].to_dict() != rebuilt.streams[name].to_dict():
                    raise EngineError(f"stream {name} full checkpoint drift")
                if stored.streams[name].missing_count != rebuilt.streams[name].missing_count:
                    raise EngineError(
                        f"stream {name} missing_count drift: stored={stored.streams[name].missing_count} "
                        f"rebuilt={rebuilt.streams[name].missing_count}"
                    )
            return {"present": True, "streams": len(stored.stream_e),
                    "global_e": round(stored.global_e, 6), "recomputed_match": True}
        check("evalues", _check_evalues)

        # -- non-circular merkle root vs ACK ------------------------------
        def _check_merkle():
            root_info = tsa.compute_data_merkle_root(self.root)
            ack_path = self._p("state", "ACK.json")
            if not ack_path.exists():
                return {"present": False,
                        "data_merkle_root": root_info["data_merkle_root"]}
            ack = self._read_json(ack_path)
            if "stream_status" in ack and ack["stream_status"] != self._stream_status():
                raise EngineError("ACK stream feedback differs from frames")
            inputs = [rel for rel, _ in
                      tsa.collect_merkle_inputs(self.root)]
            if any(rel == "state/ACK.json" or rel.startswith("ledger/")
                   for rel in inputs):
                raise EngineError("merkle inputs include ACK.json or ledger/**")
            if ack.get("data_merkle_root") != root_info["data_merkle_root"]:
                raise EngineError(
                    "ACK data_merkle_root does not match recomputed root "
                    f"({ack.get('data_merkle_root')} != "
                    f"{root_info['data_merkle_root']}) — data changed after the "
                    "last ACK; run another cycle")
            return {"present": True,
                    "data_merkle_root": root_info["data_merkle_root"],
                    "leaf_count": root_info["leaf_count"]}
        check("merkle_ack", _check_merkle)
        def _check_ledger():
            import base64
            count = sealed = 0
            for path in sorted(self._p("ledger").glob("*/merkle-*.json")):
                rec = self._read_json(path)
                manifest = rec["leaf_manifest"]
                if len(manifest) != rec["leaf_count"] or tsa.root_from_manifest(manifest) != rec["data_merkle_root"]:
                    raise EngineError("historical ledger manifest root mismatch")
                if rec.get("tsr") is not None:
                    raw = self._read_json(path.with_suffix(".tsr"))
                    der = base64.b64decode(raw["tsr_base64"], validate=True)
                    proof = tsa.verify_tsr_crypto(der, self.tsa_cas, self.tsa_extra_certs)
                    if not proof.get("crypto_verified") or tsa.parse_tsr(der).get("message_imprint_hash_hex") != rec["data_merkle_root"]:
                        raise EngineError("historical ledger TSA proof invalid")
                    sealed += 1
                count += 1
            return {"checkpoints":count,"sealed":sealed}
        check("historical_ledger", _check_ledger)

        return report
