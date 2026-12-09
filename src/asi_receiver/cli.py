"""ASI Receiver v6 — command-line interface."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import codec, crypto, evalue, rs, tsa
from .engine import ReceiverEngine


def generate_vectors() -> dict:
    """Generate deterministic verified wire test vectors for all 6 frame types."""
    # Type 1: STREAM_CHUNK (RS-512)
    t1_payload = (1).to_bytes(2, "big") + (0).to_bytes(2, "big") + (1).to_bytes(2, "big") + b"HELLO"
    t1_wire = codec.encode_frame("RS-512", codec.STREAM_CHUNK, t1_payload)

    # Type 2: FORESIGHT_COMMIT (RS-512)
    t2_epoch = codec.iso_to_epoch_min("2026-12-13T00:00:00Z")
    t2_pred = bytes.fromhex("42" * 11)
    t2_payload = (1).to_bytes(2, "big") + bytes([2]) + t2_epoch.to_bytes(4, "big") + t2_pred
    t2_wire = codec.encode_frame("RS-512", codec.FORESIGHT_COMMIT, t2_payload)

    # Type 3: KEY_REGISTER part 0 (RS-512)
    t3_key_p0 = bytes(range(14))
    t3_payload = (1).to_bytes(2, "big") + bytes([1, 0]) + t3_key_p0
    t3_wire = codec.encode_frame("RS-512", codec.KEY_REGISTER, t3_payload)

    # Type 4: CAPABILITY_PROOF (RS-512)
    t4_witness = bytes(range(16))
    t4_payload = (7).to_bytes(2, "big") + t4_witness
    t4_wire = codec.encode_frame("RS-512", codec.CAPABILITY_PROOF, t4_payload)

    # Type 5: ACK_ECHO (RS-512 and RS-256)
    t5_512_payload = (3).to_bytes(2, "big") + bytes(range(16))
    t5_512_wire = codec.encode_frame("RS-512", codec.ACK_ECHO, t5_512_payload)
    t5_256_payload = (3).to_bytes(2, "big") + bytes(range(4))
    t5_256_wire = codec.encode_frame("RS-256", codec.ACK_ECHO, t5_256_payload)

    # Type 6: STREAM_CHUNK_SHORT (RS-256)
    t6_payload = bytes([9, 0, 1]) + b"OK"
    t6_wire = codec.encode_frame("RS-256", codec.STREAM_CHUNK_SHORT, t6_payload)

    # Self-verify every generated vector via decode_frame
    assert codec.decode_frame("RS-512", t1_wire)["data"] == b"HELLO"
    assert codec.decode_frame("RS-512", t2_wire)["prediction_prefix"] == t2_pred
    assert codec.decode_frame("RS-512", t3_wire)["key_part"] == t3_key_p0
    assert codec.decode_frame("RS-512", t4_wire)["witness"] == t4_witness
    assert codec.decode_frame("RS-512", t5_512_wire)["ack_seq"] == 3
    assert codec.decode_frame("RS-256", t5_256_wire)["ack_seq"] == 3
    assert codec.decode_frame("RS-256", t6_wire)["data"] == b"OK"

    return {
        "stream_chunk_rs512": {
            "profile": "RS-512",
            "frame_type": codec.STREAM_CHUNK,
            "payload_hex": t1_payload.hex(),
            "wire_hex": t1_wire.hex(),
        },
        "foresight_commit_rs512": {
            "profile": "RS-512",
            "frame_type": codec.FORESIGHT_COMMIT,
            "key_id": 1,
            "target_source": 2,
            "target_time_iso": "2026-12-13T00:00:00Z",
            "prediction_prefix_hex": t2_pred.hex(),
            "payload_hex": t2_payload.hex(),
            "wire_hex": t2_wire.hex(),
        },
        "key_register_part0_rs512": {
            "profile": "RS-512",
            "frame_type": codec.KEY_REGISTER,
            "key_id": 1,
            "alg": 1,
            "part": 0,
            "payload_hex": t3_payload.hex(),
            "wire_hex": t3_wire.hex(),
        },
        "capability_proof_rs512": {
            "profile": "RS-512",
            "frame_type": codec.CAPABILITY_PROOF,
            "challenge_id": 7,
            "payload_hex": t4_payload.hex(),
            "wire_hex": t4_wire.hex(),
        },
        "ack_echo_rs512": {
            "profile": "RS-512",
            "frame_type": codec.ACK_ECHO,
            "ack_seq": 3,
            "payload_hex": t5_512_payload.hex(),
            "wire_hex": t5_512_wire.hex(),
        },
        "ack_echo_rs256": {
            "profile": "RS-256",
            "frame_type": codec.ACK_ECHO,
            "ack_seq": 3,
            "payload_hex": t5_256_payload.hex(),
            "wire_hex": t5_256_wire.hex(),
        },
        "stream_chunk_short_rs256": {
            "profile": "RS-256",
            "frame_type": codec.STREAM_CHUNK_SHORT,
            "payload_hex": t6_payload.hex(),
            "wire_hex": t6_wire.hex(),
        },
    }


def run_selftest(repo_root: Path) -> dict:
    """Run deterministic offline self-tests across all v6 subsystems."""
    checks: dict[str, str] = {}

    # 1. RS(64,32) and RS(32,16) max-error recovery
    msg32 = bytes(range(32))
    w64 = bytearray(rs.encode(msg32, 64, 32))
    for i in range(16):
        w64[i * 3] ^= 0xA5
    dec32, nerr = rs.decode(bytes(w64), 64, 32)
    assert dec32 == msg32 and nerr == 16
    checks["rs_64_32_t16"] = "ok"

    msg16 = bytes(range(16))
    w32 = bytearray(rs.encode(msg16, 32, 16))
    for i in range(8):
        w32[i * 3] ^= 0x5A
    dec16, nerr2 = rs.decode(bytes(w32), 32, 16)
    assert dec16 == msg16 and nerr2 == 8
    checks["rs_32_16_t8"] = "ok"

    # 2. All 6 wire frame vectors
    vecs = generate_vectors()
    checks["wire_vectors"] = f"ok ({len(vecs)} vectors)"

    # 3. E-value martingale invariants
    gm = evalue.GlobalMonitor()
    t0 = datetime(2026, 12, 1, 16, 0, tzinfo=timezone.utc)
    gm.observe("nqsn_marginal", t0, s=256)
    before = gm.stream_e["nqsn_marginal"]
    gm.observe("nqsn_marginal", t0 + timedelta(days=1), missing=True)
    assert gm.stream_e["nqsn_marginal"] == before
    checks["evalue_martingale"] = "ok"

    # 4. RFC 3161 DER builder & non-circular Merkle root
    digest = hashlib.sha256(b"asi-receiver-v6-selftest").digest()
    tsq = tsa.build_tsq(digest, nonce=42)
    assert tsq[0] == 0x30
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "archive").mkdir()
        (root / "state").mkdir()
        (root / "archive" / "a.json").write_text('{"a":1}\n', encoding="utf-8")
        (root / "state" / "ACK.json").write_text('{"ack_seq":1}\n', encoding="utf-8")
        r1 = tsa.compute_data_merkle_root(root)
        (root / "state" / "ACK.json").write_text('{"ack_seq":999}\n', encoding="utf-8")
        r2 = tsa.compute_data_merkle_root(root)
        assert r1["data_merkle_root"] == r2["data_merkle_root"]
    checks["tsa_and_merkle"] = "ok"

    # 5. Real signed NQSN fixtures
    f12 = repo_root / "tests" / "fixtures" / "nqsn-703412.json"
    f13 = repo_root / "tests" / "fixtures" / "nqsn-703413.json"
    if f12.is_file() and f13.is_file():
        p12 = json.loads(f12.read_text(encoding="utf-8"))["pulse"]
        d13 = json.loads(f13.read_text(encoding="utf-8"))
        v = crypto.verify_beacon20_pulse(d13["pulse"], d13["certificate_pem"], "quantum-entropy.sg", trusted_cert_ids=crypto.load_trusted_cert_ids(repo_root)["nqsn"])
        pair = crypto.verify_beacon20_pair(d13["pulse"], p12, "quantum-entropy.sg")
        assert v["verified"] and all(pair.values())
        checks["nqsn_signed_fixtures"] = "ok"
    else:
        checks["nqsn_signed_fixtures"] = "skipped (fixtures absent)"

    # 6. Real signed drand quicknet BLS12-381 fixture
    fdr = repo_root / "tests" / "fixtures" / "drand-quicknet-sample.json"
    if fdr.is_file():
        dp = json.loads(fdr.read_text(encoding="utf-8"))
        dres = crypto.verify_drand_pulse(dp)
        assert dres["verified"] and dres["bls_signature_valid"] and dres["randomness_matches_signature"]
        checks["drand_bls12381_fixture"] = "ok"
    else:
        checks["drand_bls12381_fixture"] = "skipped (fixture absent)"

    # 7. Real signed FreeTSA RFC 3161 CMS + CA chain fixture
    ftsr = repo_root / "tests" / "fixtures" / "freetsa-sample.tsr"
    fmeta = repo_root / "tests" / "fixtures" / "freetsa-sample.json"
    if ftsr.is_file() and fmeta.is_file():
        meta = json.loads(fmeta.read_text(encoding="utf-8"))
        cas = tsa.load_trusted_tsa_cas(repo_root)
        extra = tsa.load_extra_tsa_certs(repo_root)
        tres = tsa.verify_pre_issuance(
            ftsr.read_bytes(), meta["digest_hex"], "2030-01-01T00:00:00Z",
            trusted_ca_pems=cas, extra_certs_pem=extra, require_crypto=True,
        )
        assert tres["verified"] and tres["crypto_verified"]
        checks["freetsa_cms_fixture"] = "ok"
    else:
        checks["freetsa_cms_fixture"] = "skipped (fixture absent)"

    return {"ok": all(not value.startswith("skipped") for value in checks.values()), "checks": checks}


def probe_live(root: Path) -> dict:
    """Read-only connectivity and cryptographic probe; never a formal trial."""
    from . import ingest
    from datetime import date
    result = {"formal_observation":False,"sources":{}}
    for name,fetch in (
        ("nqsn",lambda: ingest.fetch_nqsn_anchor(date(2026,12,2))),
        ("nist",lambda: ingest.fetch_nist_time("2026-12-02T16:00:00.000Z")),
        ("drand",lambda: ingest.fetch_drand_round(34589855)),
    ):
        try:
            res = fetch()
            result["sources"][name] = {"ok":bool(res.get("verified")),
                "verification": {k:v for k,v in (res.get("verification") or {}).items() if isinstance(v,(bool,int,str)) and k not in ("randomness_hex","signature_hex")},
                "previous_verification": res.get("previous_verification"),
                "pair_check": res.get("pair_check"), "certificate_id": res.get("pulse",{}).get("certificateId") }
        except Exception as exc:
            result["sources"][name] = {"ok":False,"reason":type(exc).__name__+": "+str(exc)[:300]}
    try:
        digest=hashlib.sha256(b"ASI6:read-only-live-probe").digest()
        cas=tsa.load_trusted_tsa_cas(root)
        extra=tsa.load_extra_tsa_certs(root)
        token=tsa.request_tsa(digest,trusted_ca_pems=cas,extra_certs_pem=extra)
        p=tsa.verify_pre_issuance(token,digest.hex(),"2030-01-01T00:00:00Z",trusted_ca_pems=cas,extra_certs_pem=extra)
        result["sources"]["tsa"]={"ok":bool(p["crypto_verified"] and p["digest_match"])}
    except Exception as exc:
        result["sources"]["tsa"]={"ok":False,"reason":type(exc).__name__+": "+str(exc)[:300]}
    result["ok"]=all(x["ok"] for x in result["sources"].values())
    return result

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="asi-receiver", description="ASI Receiver v6 CLI")
    parser.add_argument("--root", default=".", help="Repository root directory")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("selftest", help="Run deterministic offline self-tests")
    sub.add_parser("vectors", help="Print verified RS-512 / RS-256 wire test vectors as JSON")
    sub.add_parser("verify", help="Offline full-repository replay verification")
    sub.add_parser("probe", help="Read-only live connectivity and crypto test; no observation registration")

    p_run = sub.add_parser("run", help="Execute one ingestion / detection / ledger cycle")
    p_run.add_argument("--commit", action="store_true", help="Create one atomic git commit for new records")
    p_run.add_argument("--no-tsa", action="store_true", help="Disable RFC 3161 TSA network requests")
    p_run.add_argument("--lookback-days", type=int, default=1, help="Days before today to process")

    args = parser.parse_args(argv)
    root = Path(args.root).resolve()

    if args.cmd == "vectors":
        print(json.dumps(generate_vectors(), indent=2))
        return 0
    if args.cmd == "selftest":
        res = run_selftest(root)
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    if args.cmd == "probe":
        result = probe_live(root)
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1
    if args.cmd == "verify":
        engine = ReceiverEngine(root)
        res = engine.verify()
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    if args.cmd == "run":
        engine = ReceiverEngine(root, use_tsa=not args.no_tsa, lookback_days=args.lookback_days)
        res = engine.run_cycle(commit=args.commit)
        print(json.dumps(res, indent=2))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
