"""End-to-end offline tests for ReceiverEngine, state machine, foresight promotion, and CLI."""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from asi_receiver import cli, codec, crypto, tsa
from asi_receiver.engine import ReceiverEngine
from asi_receiver.ingest import TransientFetchError


def _synthetic_tsr(digest: bytes, gen_time: str, acc_seconds: int = 1, status: int = 0) -> bytes:
    tst = tsa._der_seq(
        tsa._der_int(1),
        tsa._der_oid("2a0304"),
        tsa._der_seq(
            tsa._der_seq(tsa._der_oid(tsa._OID_SHA256)),
            tsa._der_octets(digest),
        ),
        tsa._der_int(999),
        tsa._tlv(0x18, gen_time.encode("ascii")),
        tsa._der_seq(tsa._der_int(acc_seconds)),
    )
    encap = tsa._der_seq(
        tsa._der_oid("2a864886f70d0109100104"),
        tsa._tlv(0xA0, tsa._der_octets(tst)),
    )
    signed_data = tsa._der_seq(tsa._der_int(3), tsa._der_set(), encap)
    token = tsa._der_seq(tsa._der_oid(tsa._OID_SIGNED_DATA), tsa._tlv(0xA0, signed_data))
    return tsa._der_seq(tsa._der_seq(tsa._der_int(status)), token)


def _mock_nqsn_result(day_utc: date, wire: bytes, pulse_idx: int = 100) -> dict:
    ts = f"{day_utc.isoformat()}T16:00:00.000Z"
    return {
        "source": "nqsn",
        "day_utc": day_utc.isoformat(),
        "anchor_timeStamp": ts,
        "day_hops": 0,
        "pulse": {
            "uri": f"https://quantum-entropy.sg/beacon/2.0/chain/1/pulse/{pulse_idx}",
            "version": "2.0",
            "cipherSuite": 0,
            "period": 60000,
            "chainIndex": 1,
            "pulseIndex": pulse_idx,
            "timeStamp": ts,
            "statusCode": 0,
            "localRandomValue": wire.hex(),
            "certificateId": "00" * 64,
            "external": {"sourceId": "00" * 64, "statusCode": 0, "value": "00" * 64},
            "listValues": [
                {"type": k, "uri": f"https://quantum-entropy.sg/beacon/2.0/chain/1/pulse/{pulse_idx-1}", "value": "00" * 64}
                for k in ("previous", "hour", "day", "month", "year")
            ],
            "precommitmentValue": "00" * 64,
            "signatureValue": "00" * 256,
            "outputValue": "00" * 64,
        },
        "previous": None,
        "certificate_pem": None,
        "verification": {"verified": True},
        "pair_check": {"adjacent": True, "previous_link_valid": True, "precommitment_valid": True},
        "verified": True,
    }


def _mock_nist_result(target_iso: str, randomness: bytes, pulse_idx: int = 500) -> dict:
    return {
        "source": "nist",
        "target_iso": target_iso,
        "pulse": {
            "uri": f"https://beacon.nist.gov/beacon/2.0/chain/2/pulse/{pulse_idx}",
            "version": "2.0",
            "cipherSuite": 0,
            "period": 60000,
            "chainIndex": 2,
            "pulseIndex": pulse_idx,
            "timeStamp": target_iso,
            "statusCode": 0,
            "localRandomValue": randomness.hex(),
            "certificateId": "00" * 64,
            "external": {"sourceId": "00" * 64, "statusCode": 0, "value": "00" * 64},
            "listValues": [
                {"type": k, "uri": f"https://beacon.nist.gov/beacon/2.0/chain/2/pulse/{pulse_idx-1}", "value": "00" * 64}
                for k in ("previous", "hour", "day", "month", "year")
            ],
            "precommitmentValue": "00" * 64,
            "signatureValue": "00" * 256,
            "outputValue": "00" * 64,
        },
        "verified": True,
    }


class TestEngineStateMachine(unittest.TestCase):
    def test_transient_error_stays_pending_until_deadline_then_expires(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            day = date(2026, 12, 10)

            def failing_fetch(_day):
                raise TransientFetchError("temporary network outage")

            engine = ReceiverEngine(root, nqsn_fetch=failing_fetch, process_drand=False, use_tsa=False)

            # Before hard deadline (D+2T00:00:00Z): must remain PENDING, no file written
            res1 = engine.process_nqsn_day(day, datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc))
            self.assertEqual(res1["status"], "PENDING")
            self.assertFalse(engine.nqsn_slot_path(day).exists())
            self.assertFalse(engine.nqsn_expired_path(day).exists())

            # At/after hard deadline: transitions to EXPIRED_MISSING
            res2 = engine.process_nqsn_day(day, datetime(2026, 12, 12, 0, 0, tzinfo=timezone.utc))
            self.assertEqual(res2["status"], "EXPIRED_MISSING")
            self.assertTrue(engine.nqsn_expired_path(day).exists())

    def test_verified_record_is_append_only_never_overwritten(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            day = date(2026, 12, 10)
            wire = bytes(range(64))

            engine = ReceiverEngine(
                root,
                nqsn_fetch=lambda d: _mock_nqsn_result(d, wire),
                process_drand=False,
                use_tsa=False,
            )
            r1 = engine.process_nqsn_day(day, datetime(2026, 12, 11, 1, 0, tzinfo=timezone.utc))
            self.assertEqual(r1["status"], "VERIFIED")
            before_text = engine.nqsn_slot_path(day).read_text(encoding="utf-8")

            # Subsequent call with different mock data must NOT overwrite existing VERIFIED file
            engine.nqsn_fetch = lambda d: _mock_nqsn_result(d, b"\xff" * 64)
            r2 = engine.process_nqsn_day(day, datetime(2026, 12, 11, 2, 0, tzinfo=timezone.utc))
            self.assertEqual(r2["status"], "VERIFIED")
            self.assertEqual(engine.nqsn_slot_path(day).read_text(encoding="utf-8"), before_text)

    def test_closed_loop_key_register_and_tsa_verified_foresight_promotes_key(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key_bytes = bytes(range(32))
            target_iso = "2026-12-20T00:00:00Z"
            target_epoch = codec.iso_to_epoch_min(target_iso)
            target_rand = bytes.fromhex("ab" * 11 + "00" * 53)

            # Encode 3 KEY_REGISTER frames + 1 FORESIGHT_COMMIT frame across 4 days
            wires = {
                date(2026, 12, 10): codec.encode_frame("RS-512", codec.KEY_REGISTER, (7).to_bytes(2, "big") + bytes([1, 0]) + key_bytes[0:14]),
                date(2026, 12, 11): codec.encode_frame("RS-512", codec.KEY_REGISTER, (7).to_bytes(2, "big") + bytes([1, 1]) + key_bytes[14:28]),
                date(2026, 12, 12): codec.encode_frame("RS-512", codec.KEY_REGISTER, (7).to_bytes(2, "big") + bytes([1, 2]) + key_bytes[28:32]),
                date(2026, 12, 13): codec.encode_frame(
                    "RS-512",
                    codec.FORESIGHT_COMMIT,
                    (7).to_bytes(2, "big") + bytes([2]) + target_epoch.to_bytes(4, "big") + target_rand[:11],
                ),
            }

            # Valid TSA token issued 2026-12-14T00:00:00Z with 5s accuracy (< 2026-12-20T00:00:00Z)
            def mock_tsa(digest: bytes) -> bytes:
                return _synthetic_tsr(digest, "20261214000000Z", acc_seconds=5)

            engine = ReceiverEngine(
                root,
                nqsn_fetch=lambda d: _mock_nqsn_result(d, wires[d], pulse_idx=700000 + d.day),
                nist_fetch=lambda iso: _mock_nist_result(iso, target_rand),
                tsa_requester=mock_tsa,
                process_drand=False,
                use_tsa=True,
            )

            # Cycle 1 (before target maturity): ingest 4 days -> key assembled, foresight committed + TSA stamped
            rep1 = engine.run_cycle(
                days=sorted(wires.keys()),
                now=datetime(2026, 12, 14, 1, 0, tzinfo=timezone.utc),
            )
            self.assertEqual(rep1["keys"], [7])
            self.assertEqual(len(rep1["foresight_new"]), 1)
            key_path = root / "signals" / "keys" / "0007.json"
            self.assertEqual(json.loads(key_path.read_text(encoding="utf-8"))["status"], "assembled")

            # Cycle 2 (after target maturity): resolves foresight -> promotes key to foresight_verified
            rep2 = engine.run_cycle(
                days=[date(2026, 12, 13)],
                now=datetime(2026, 12, 20, 1, 0, tzinfo=timezone.utc),
            )
            self.assertEqual(len(rep2["foresight_resolved"]), 1)
            self.assertEqual(rep2["foresight_resolved"][0]["status"], "foresight_verified")
            self.assertEqual(json.loads(key_path.read_text(encoding="utf-8"))["status"], "foresight_verified")

            # Verify offline replay passes and ACK is non-circular
            vrep = engine.verify()
            self.assertTrue(vrep["ok"], vrep["errors"])

    def test_late_tsa_accuracy_blocks_key_promotion(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key_bytes = bytes(range(32))
            target_iso = "2026-12-20T00:00:00Z"
            target_epoch = codec.iso_to_epoch_min(target_iso)
            target_rand = bytes.fromhex("cd" * 11 + "00" * 53)

            wires = {
                date(2026, 12, 10): codec.encode_frame("RS-512", codec.KEY_REGISTER, (9).to_bytes(2, "big") + bytes([1, 0]) + key_bytes[0:14]),
                date(2026, 12, 11): codec.encode_frame("RS-512", codec.KEY_REGISTER, (9).to_bytes(2, "big") + bytes([1, 1]) + key_bytes[14:28]),
                date(2026, 12, 12): codec.encode_frame("RS-512", codec.KEY_REGISTER, (9).to_bytes(2, "big") + bytes([1, 2]) + key_bytes[28:32]),
                date(2026, 12, 13): codec.encode_frame(
                    "RS-512",
                    codec.FORESIGHT_COMMIT,
                    (9).to_bytes(2, "big") + bytes([2]) + target_epoch.to_bytes(4, "big") + target_rand[:11],
                ),
            }

            # TSA genTime is 5s before target, BUT accuracy is 10s -> genTime + acc > target -> MUST FAIL!
            def late_tsa(digest: bytes) -> bytes:
                return _synthetic_tsr(digest, "20261219235955Z", acc_seconds=10)

            engine = ReceiverEngine(
                root,
                nqsn_fetch=lambda d: _mock_nqsn_result(d, wires[d], pulse_idx=710000 + d.day),
                nist_fetch=lambda iso: _mock_nist_result(iso, target_rand),
                tsa_requester=late_tsa,
                process_drand=False,
                use_tsa=True,
            )
            engine.run_cycle(days=sorted(wires.keys()), now=datetime(2026, 12, 14, 1, 0, tzinfo=timezone.utc))
            rep2 = engine.run_cycle(days=[date(2026, 12, 13)], now=datetime(2026, 12, 20, 1, 0, tzinfo=timezone.utc))
            self.assertEqual(rep2["foresight_resolved"][0]["status"], "tsr_pre_issuance_failed")
            key_path = root / "signals" / "keys" / "0009.json"
            self.assertEqual(json.loads(key_path.read_text(encoding="utf-8"))["status"], "assembled")

    def test_cli_selftest_and_vectors(self):
        repo_root = Path(__file__).resolve().parents[1]
        res = cli.run_selftest(repo_root)
        self.assertTrue(res["ok"])
        vecs = cli.generate_vectors()
        self.assertEqual(len(vecs), 7)


if __name__ == "__main__":
    unittest.main()
