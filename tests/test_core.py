"""ASI Receiver v6 — core module test suite (unittest).

Covers:
* rs.py        — GF(2^8) systematic RS(64,32)/RS(32,16) codec
* codec.py     — wire framing, all 6 frame types, reassemblers, epoch helpers
* crypto.py    — NQSN Beacon 2.0 fixtures (RSA-PKCS#1 v1.5 SHA-512), drand
* evalue.py    — always-valid e-value monitors (filtration discipline)
* tsa.py       — RFC 3161 DER build/parse, pre-issuance check, Merkle ledger
"""
from __future__ import annotations

import hashlib
import json
import math
import random
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from asi_receiver import rs, codec, crypto, evalue, tsa  # noqa: E402
from asi_receiver.rs import RSDecodeError  # noqa: E402
from asi_receiver.codec import CodecError  # noqa: E402


def utc(y, mo, d, h=0, mi=0, s=0):
    return datetime(y, mo, d, h, mi, s, tzinfo=timezone.utc)


# --------------------------------------------------------------------- RS


class TestRS(unittest.TestCase):
    def test_roundtrip_clean(self):
        for n, k in ((64, 32), (32, 16)):
            data = bytes((i * 7 + 3) % 256 for i in range(k))
            wire = rs.encode(data, n, k)
            self.assertEqual(len(wire), n)
            info, num = rs.decode(wire, n, k)
            self.assertEqual(info, data)
            self.assertEqual(num, 0)

    def test_codeword_is_valid_root(self):
        # C(alpha^i) == 0 for i in range(n-k): syndromes must vanish.
        data = bytes(range(32))
        wire = rs.encode(data, 64, 32)
        self.assertEqual(rs._syndromes(wire, 32), [0] * 32)

    def test_rs6432_correctable(self):
        data = bytes((i * 11 + 5) % 256 for i in range(32))
        wire0 = rs.encode(data, 64, 32)
        for e in range(0, 17):
            wire = bytearray(wire0)
            for j in range(e):
                pos = (j * 3 + 1) % 64          # distinct positions
                wire[pos] ^= (0x5A + j) & 0xFF if wire[pos] == 0 else 0xFF
                if wire[pos] == wire0[pos]:
                    wire[pos] = (wire0[pos] + 1) % 256
            info, num = rs.decode(bytes(wire), 64, 32)
            self.assertEqual(info, data, f"RS(64,32) e={e}")
            self.assertEqual(num, e, f"RS(64,32) corrected count e={e}")

    def test_rs6432_17_errors_rejected(self):
        data = bytes((i * 11 + 5) % 256 for i in range(32))
        wire = bytearray(rs.encode(data, 64, 32))
        for j in range(17):
            pos = (j * 3 + 1) % 64
            wire[pos] = (wire[pos] + 1 + j) % 256
        with self.assertRaises(RSDecodeError):
            rs.decode(bytes(wire), 64, 32)

    def test_rs3216_correctable(self):
        data = bytes((i * 13 + 9) % 256 for i in range(16))
        wire0 = rs.encode(data, 32, 16)
        for e in range(0, 9):
            wire = bytearray(wire0)
            for j in range(e):
                pos = (j * 5 + 2) % 32
                wire[pos] = (wire[pos] + 1 + j) % 256
            info, num = rs.decode(bytes(wire), 32, 16)
            self.assertEqual(info, data, f"RS(32,16) e={e}")
            self.assertEqual(num, e, f"RS(32,16) corrected count e={e}")

    def test_rs3216_9_errors_rejected(self):
        data = bytes((i * 13 + 9) % 256 for i in range(16))
        wire = bytearray(rs.encode(data, 32, 16))
        for j in range(9):
            pos = (j * 5 + 2) % 32
            wire[pos] = (wire[pos] + 1 + j) % 256
        with self.assertRaises(RSDecodeError):
            rs.decode(bytes(wire), 32, 16)

    def test_encode_input_validation(self):
        with self.assertRaises(ValueError):
            rs.encode(b"\x00" * 31, 64, 32)     # wrong info length
        with self.assertRaises(ValueError):
            rs.encode(b"\x00" * 48, 96, 48)     # unsupported parameters

    def test_gf_field_sanity(self):
        # alpha = 2 is primitive under 0x11D: order 255.
        self.assertEqual(rs.gf_pow(2, 255), 1)
        self.assertEqual(rs.gf_pow(2, 1), 2)
        for a in (1, 50, 255):
            self.assertEqual(rs.gf_mul(a, rs.gf_inv(a)), 1)


# ------------------------------------------------------------------ codec


def payload_stream_chunk(stream_id, idx, total, data):
    return (stream_id.to_bytes(2, "big") + idx.to_bytes(2, "big")
            + total.to_bytes(2, "big") + data)


def payload_short(stream_id, idx, total, data):
    return bytes([stream_id, idx, total]) + data


class TestCodec(unittest.TestCase):
    def test_stream_chunk_roundtrip(self):
        p = payload_stream_chunk(0x0102, 0, 3, b"0123456789ab")
        wire = codec.encode_frame("RS-512", codec.STREAM_CHUNK, p)
        self.assertEqual(len(wire), 64)
        f = codec.decode_frame("RS-512", wire)
        self.assertEqual(f["type_name"], "STREAM_CHUNK")
        self.assertEqual(f["stream_id"], 0x0102)
        self.assertEqual(f["chunk_idx"], 0)
        self.assertEqual(f["total_chunks"], 3)
        self.assertEqual(f["data"], b"0123456789ab")

    def test_foresight_commit_roundtrip(self):
        em = codec.iso_to_epoch_min("2026-03-01T12:30:00Z")
        p = ((7).to_bytes(2, "big") + bytes([2]) + em.to_bytes(4, "big")
             + bytes(range(11)))
        wire = codec.encode_frame("RS-512", codec.FORESIGHT_COMMIT, p)
        f = codec.decode_frame("RS-512", wire)
        self.assertEqual(f["key_id"], 7)
        self.assertEqual(f["target_source"], 2)
        self.assertEqual(f["target_epoch_min"], em)
        self.assertEqual(f["prediction_prefix"], bytes(range(11)))

    def test_key_register_parts(self):
        key = bytes(range(32))
        frames = []
        for part, chunk in ((0, key[0:14]), (1, key[14:28]), (2, key[28:32])):
            p = (42).to_bytes(2, "big") + bytes([1, part]) + chunk
            wire = codec.encode_frame("RS-512", codec.KEY_REGISTER, p)
            frames.append(codec.decode_frame("RS-512", wire))
        self.assertEqual([f["length"] for f in frames], [18, 18, 8])
        res = codec.assemble_key(frames)
        self.assertEqual(res["key_id"], 42)
        self.assertEqual(res["alg_name"], "Ed25519")
        self.assertEqual(bytes.fromhex(res["key_hex"]), key)

    def test_key_register_conflict_and_incomplete(self):
        key = bytes(range(32))
        def kr(kid, alg, part, chunk):
            p = kid.to_bytes(2, "big") + bytes([alg, part]) + chunk
            return codec.decode_frame(
                "RS-512", codec.encode_frame("RS-512", codec.KEY_REGISTER, p))
        good = [kr(1, 1, 0, key[0:14]), kr(1, 1, 1, key[14:28]),
                kr(1, 1, 2, key[28:32])]
        self.assertIsNotNone(codec.assemble_key(good))
        conflict = list(good) + [kr(1, 1, 1, b"\xAA" * 14)]
        self.assertIsNone(codec.assemble_key(conflict))
        alg_clash = [kr(1, 1, 0, key[0:14]), kr(1, 2, 1, key[14:28]),
                     kr(1, 1, 2, key[28:32])]
        self.assertIsNone(codec.assemble_key(alg_clash))
        self.assertIsNone(codec.assemble_key(good[:2]))   # missing part 2

    def test_key_register_key_id_zero_rejected(self):
        p = (0).to_bytes(2, "big") + bytes([1, 0]) + bytes(14)
        wire = codec.encode_frame("RS-512", codec.KEY_REGISTER, p)
        with self.assertRaises(CodecError):
            codec.decode_frame("RS-512", wire)

    def test_capability_proof_roundtrip(self):
        p = bytes([0, 9]) + bytes(range(16))
        wire = codec.encode_frame("RS-512", codec.CAPABILITY_PROOF, p)
        f = codec.decode_frame("RS-512", wire)
        self.assertEqual(f["challenge_id"], 9)
        self.assertEqual(f["witness"], bytes(range(16)))

    def test_ack_echo_both_profiles(self):
        p18 = (5).to_bytes(2, "big") + bytes(range(16))
        f = codec.decode_frame(
            "RS-512", codec.encode_frame("RS-512", codec.ACK_ECHO, p18))
        self.assertEqual(f["ack_seq"], 5)
        self.assertEqual(f["root_prefix"], bytes(range(16)))
        p6 = (5).to_bytes(2, "big") + bytes(range(4))
        f2 = codec.decode_frame(
            "RS-256", codec.encode_frame("RS-256", codec.ACK_ECHO, p6))
        self.assertEqual(f2["ack_seq"], 5)
        self.assertEqual(f2["root_prefix"], bytes(range(4)))

    def test_stream_chunk_short_roundtrip(self):
        p = payload_short(3, 1, 2, b"\xde\xad")
        wire = codec.encode_frame("RS-256", codec.STREAM_CHUNK_SHORT, p)
        self.assertEqual(len(wire), 32)
        f = codec.decode_frame("RS-256", wire)
        self.assertEqual(f["type_name"], "STREAM_CHUNK_SHORT")
        self.assertEqual((f["stream_id"], f["chunk_idx"], f["total_chunks"]),
                         (3, 1, 2))
        self.assertEqual(f["data"], b"\xde\xad")

    def test_profile_mismatch_rejections(self):
        cases = [
            ("RS-256", codec.STREAM_CHUNK, payload_stream_chunk(1, 0, 1, b"a")),
            ("RS-512", codec.STREAM_CHUNK_SHORT, payload_short(1, 0, 1, b"a")),
            ("RS-256", codec.FORESIGHT_COMMIT, bytes(18)),
            ("RS-256", codec.KEY_REGISTER, bytes(18)),
            ("RS-256", codec.CAPABILITY_PROOF, bytes(18)),
        ]
        for profile, ftype, payload in cases:
            with self.assertRaises(CodecError):
                codec.encode_frame(profile, ftype, payload)
        # decode-side rejection too (crafted wire of wrong profile)
        with self.assertRaises(CodecError):
            codec.decode_frame(
                "RS-256", codec.encode_frame("RS-512", codec.ACK_ECHO,
                                             (1).to_bytes(2, "big") + bytes(16)))

    def test_tag_tamper_rejected(self):
        p = (5).to_bytes(2, "big") + bytes(range(16))
        info = bytearray()
        info += codec.MAGIC
        info.append((codec.VER_NIBBLE << 4) | codec.ACK_ECHO)
        info.append(len(p))
        info += p
        info += bytes(18 - len(p))
        info += codec.compute_tag("RS-512", bytes(info))
        info[24] ^= 0xFF                      # tamper tag
        wire = rs.encode(bytes(info), 64, 32)
        with self.assertRaises(CodecError):
            codec.decode_frame("RS-512", wire)

    def test_nonzero_padding_rejected(self):
        p = (5).to_bytes(2, "big") + bytes(range(4))   # length 6, padded to 18
        info = bytearray()
        info += codec.MAGIC
        info.append((codec.VER_NIBBLE << 4) | codec.ACK_ECHO)
        info.append(len(p))
        info += p
        info += bytes(18 - len(p))
        info[12] = 0xFF                     # dirty padding byte
        info += codec.compute_tag("RS-512", bytes(info))   # tag still valid
        wire = rs.encode(bytes(info), 64, 32)
        with self.assertRaises(CodecError):
            codec.decode_frame("RS-512", wire)

    def test_bad_magic_and_version_rejected(self):
        info = bytearray(b"XXXX")
        info.append((codec.VER_NIBBLE << 4) | codec.ACK_ECHO)
        info.append(18)
        info += bytes(18)
        info += codec.compute_tag("RS-512", bytes(info))
        with self.assertRaises(CodecError):
            codec.decode_frame("RS-512", rs.encode(bytes(info), 64, 32))

    def test_corrected_frame_decodes(self):
        p = payload_stream_chunk(9, 0, 1, b"xyz")
        wire = bytearray(codec.encode_frame("RS-512", codec.STREAM_CHUNK, p))
        wire[5] ^= 0x11
        wire[40] ^= 0x22
        f = codec.decode_frame("RS-512", bytes(wire))
        self.assertEqual(f["num_corrected"], 2)
        self.assertEqual(f["data"], b"xyz")

    def test_assemble_stream_out_of_order_and_conflict(self):
        def sc(sid, idx, total, data):
            return codec.decode_frame(
                "RS-512",
                codec.encode_frame("RS-512", codec.STREAM_CHUNK,
                                   payload_stream_chunk(sid, idx, total, data)))
        a, b, c = sc(1, 0, 3, b"a" * 12), sc(1, 2, 3, b"ccc"), sc(1, 1, 3, b"b" * 12)
        res = codec.assemble_stream([a, c, b])          # out-of-order input
        self.assertEqual(res["streams"][0]["data"], b"a" * 12 + b"b" * 12 + b"ccc")
        self.assertEqual(res["frame_count"], 3)
        conflict = sc(1, 1, 3, b"B" * 12)
        self.assertIsNone(codec.assemble_stream([a, b, c, conflict]))
        self.assertIsNone(codec.assemble_stream([a, b]))          # incomplete
        self.assertIsNone(codec.assemble_stream([a, sc(1, 0, 4, b"a" * 12)]))  # total clash

    def test_epoch_helpers(self):
        self.assertEqual(codec.epoch_min_to_iso(0), "2026-01-01T00:00:00Z")
        self.assertEqual(codec.epoch_min_to_iso(1440), "2026-01-02T00:00:00Z")
        self.assertEqual(codec.iso_to_epoch_min("2026-01-01T00:00:00Z"), 0)
        self.assertEqual(codec.iso_to_epoch_min("2026-01-08T00:00:00Z"), 10080)
        self.assertEqual(
            codec.iso_to_epoch_min(codec.epoch_min_to_iso(123456)), 123456)
        with self.assertRaises(ValueError):
            codec.epoch_min_to_iso(-1)
        with self.assertRaises(ValueError):
            codec.iso_to_epoch_min("2025-12-31T23:59:59Z")     # before epoch
        with self.assertRaises(ValueError):
            codec.iso_to_epoch_min("2026-01-01T00:00:00")      # naive


# ---------------------------------------------------------------- crypto


def load_fixture(name):
    with open(HERE / "fixtures" / name) as fh:
        return json.load(fh)


@unittest.skipUnless(crypto._CRYPTO_AVAILABLE, "cryptography not installed")
class TestCryptoNQSN(unittest.TestCase):
    def setUp(self):
        self.p12 = load_fixture("nqsn-703412.json")["pulse"]
        self.p13 = load_fixture("nqsn-703413.json")
        self.pulse = self.p13["pulse"]
        self.cert_pem = self.p13["certificate_pem"]

    def test_single_pulse_verifies(self):
        res = crypto.verify_beacon20_pulse(
            self.pulse,
            self.cert_pem,
            "quantum-entropy.sg",
            trusted_cert_ids=[self.pulse["certificateId"]],
        )
        self.assertTrue(res["signature_math_valid"])
        self.assertTrue(res["output_hash_valid"])
        self.assertTrue(res["certificate_pem_hash_valid"])
        self.assertTrue(res["certificate_explicitly_trusted"])
        self.assertTrue(res["verified"])
        self.assertEqual(res["certificate_sha512"],
                         self.pulse["certificateId"])

    def test_untrusted_cert_rejected_by_default(self):
        res = crypto.verify_beacon20_pulse(
            self.pulse, self.cert_pem, "quantum-entropy.sg")
        self.assertTrue(res["signature_math_valid"])
        self.assertFalse(res["certificate_explicitly_trusted"])
        self.assertFalse(res["verified"])

    def test_self_signed_cert_rejected_with_pinned_ids(self):
        res = crypto.verify_beacon20_pulse(
            self.pulse,
            self.cert_pem,
            "quantum-entropy.sg",
            trusted_cert_ids=["ff" * 64],
        )
        self.assertTrue(res["signature_math_valid"])
        self.assertFalse(res["certificate_explicitly_trusted"])
        self.assertFalse(res["verified"])

    def test_pair_verifies(self):
        res = crypto.verify_beacon20_pair(
            self.pulse, self.p12, "quantum-entropy.sg")
        self.assertTrue(res["previous_link_valid"])
        self.assertTrue(res["precommitment_valid"])
        self.assertTrue(res["adjacent"])

    def test_tampered_local_random_fails(self):
        bad = dict(self.pulse)
        lv = bytes.fromhex(bad["localRandomValue"])
        lv = bytes([lv[0] ^ 0x01]) + lv[1:]
        bad["localRandomValue"] = lv.hex()
        res = crypto.verify_beacon20_pulse(
            bad, self.cert_pem, "quantum-entropy.sg")
        self.assertFalse(res["signature_math_valid"])
        self.assertFalse(res["output_hash_valid"])
        self.assertFalse(res["verified"])

    def test_message_serialization_deterministic(self):
        m1 = crypto.message(self.pulse, "quantum-entropy.sg")
        m2 = crypto.message(self.pulse, "quantum-entropy.sg")
        self.assertEqual(m1, m2)
        self.assertIn(b"https://quantum-entropy.sg/beacon/2.0/chain/1/pulse/703413", m1[:80])

    def test_unsupported_host_rejected(self):
        with self.assertRaises(ValueError):
            crypto.verify_beacon20_pulse(
                self.pulse, self.cert_pem, "evil.example.com")

    def test_nist_host_supported(self):
        nist_pulse = dict(self.pulse)
        nist_pulse["uri"] = f"https://beacon.nist.gov/beacon/2.0/chain/{nist_pulse['chainIndex']}/pulse/{nist_pulse['pulseIndex']}"
        res = crypto.verify_beacon20_pulse(
            nist_pulse, self.cert_pem, "beacon.nist.gov")
        self.assertFalse(res["signature_math_valid"])


class TestCryptoDRand(unittest.TestCase):
    def test_live_bls12381_fixture_verifies_and_rejects_tamper(self):
        pulse = load_fixture("drand-quicknet-sample.json")
        res = crypto.verify_drand_pulse(pulse)
        self.assertTrue(res["verified"])
        self.assertTrue(res["bls_signature_valid"])
        self.assertTrue(res["randomness_matches_signature"])
        self.assertEqual(res["expected_time"], crypto.drand_time_for_round(pulse["round"]))

        # Tamper randomness -> must fail
        bad_r = dict(pulse)
        rb = bytearray.fromhex(bad_r["randomness"])
        rb[0] ^= 0x01
        bad_r["randomness"] = rb.hex()
        self.assertFalse(crypto.verify_drand_pulse(bad_r)["verified"])

        # Tamper BLS signature -> must fail
        bad_s = dict(pulse)
        sb = bytearray.fromhex(bad_s["signature"])
        sb[0] ^= 0x01
        bad_s["signature"] = sb.hex()
        bad_s["randomness"] = hashlib.sha256(bytes(sb)).hexdigest()
        res_bad = crypto.verify_drand_pulse(bad_s)
        self.assertTrue(res_bad["randomness_matches_signature"])
        self.assertFalse(res_bad["bls_signature_valid"])
        self.assertFalse(res_bad["verified"])

    def test_expected_round_mismatch(self):
        pulse = load_fixture("drand-quicknet-sample.json")
        res = crypto.verify_drand_pulse(pulse, expected_round=pulse["round"] + 1)
        self.assertFalse(res["expected_round_ok"])
        self.assertFalse(res["verified"])

    def test_missing_fields(self):
        with self.assertRaises(ValueError):
            crypto.verify_drand_pulse({"round": 5, "randomness": "00" * 32})
        with self.assertRaises(ValueError):
            crypto.verify_drand_pulse(
                {"round": 5, "randomness": "00" * 31, "signature": "11" * 48})


# ---------------------------------------------------------------- evalue


class TestEvalue(unittest.TestCase):
    def test_neutral_stream_stays_bounded(self):
        rng = random.Random(42)
        mon = evalue.StreamMonitor("custom:neutral", 64)
        ts = utc(2026, 1, 1)
        for i in range(200):
            ts += timedelta(seconds=60)
            s = sum(rng.choice([0, 1]) for _ in range(64))
            e = mon.observe(ts, s)
            self.assertTrue(1e-4 < e < 1e4, f"e={e} at step {i}")
        self.assertFalse(mon.alert)

    def test_exact_single_lambda_value(self):
        bits = 16
        mon = evalue.StreamMonitor("custom:exact", bits,
                                   lambdas=(0.25,), weights=(1.0,))
        ts = utc(2026, 1, 1)
        s = 10
        e = mon.observe(ts, s)
        expected = (1.25 ** s) * (0.75 ** (bits - s))
        self.assertAlmostEqual(e, expected, places=12)

    def test_missing_keeps_e_unchanged(self):
        mon = evalue.StreamMonitor("custom:m", 32)
        ts = utc(2026, 1, 1)
        e1 = mon.observe(ts, 20)
        ts += timedelta(hours=1)
        e2 = mon.observe_missing(ts)
        self.assertEqual(e1, e2)                    # exact, not approximate
        self.assertEqual(mon.missing_count, 1)
        self.assertEqual(mon.update_count, 1)

    def test_out_of_order_raises(self):
        mon = evalue.StreamMonitor("custom:o", 8)
        ts = utc(2026, 1, 1)
        mon.observe(ts, 4)
        with self.assertRaises(ValueError):
            mon.observe(ts, 4)                      # equal timestamp
        with self.assertRaises(ValueError):
            mon.observe(ts - timedelta(seconds=1), 4)

    def test_naive_timestamp_raises(self):
        mon = evalue.StreamMonitor("custom:n", 8)
        with self.assertRaises(ValueError):
            mon.observe(datetime(2026, 1, 1), 4)

    def test_biased_stream_alerts(self):
        gm = evalue.GlobalMonitor()
        ts = utc(2026, 1, 1)
        for i in range(20):
            ts += timedelta(seconds=60)
            gm.observe("nqsn_marginal", ts, s=64)   # all bits matched
        self.assertGreater(gm.global_e, evalue.ALERT_THRESHOLD)
        self.assertTrue(gm.alert)
        self.assertTrue(gm.streams["nqsn_marginal"].alert)
        # untouched streams stay at E = 1
        self.assertAlmostEqual(gm.streams["nist_marginal"].stream_e, 1.0)

    def test_global_average_and_serialization(self):
        gm = evalue.GlobalMonitor()
        ts = utc(2026, 2, 1)
        gm.observe("nist_marginal", ts, s=100)
        ts += timedelta(minutes=1)
        gm.observe("drand_marginal", ts, s=50)
        avg = math.fsum(gm.stream_e.values()) / evalue.K_STREAMS
        self.assertAlmostEqual(gm.global_e, avg, places=9)
        d = gm.to_dict()
        self.assertEqual(d["schema"], "asi-receiver.v6/evalues")
        gm2 = evalue.GlobalMonitor.from_dict(json.loads(json.dumps(d)))
        self.assertAlmostEqual(gm2.global_e, gm.global_e, places=9)
        self.assertEqual(gm2.streams["nist_marginal"].update_count, 1)

    def test_missing_via_global_monitor(self):
        gm = evalue.GlobalMonitor()
        ts = utc(2026, 1, 1)
        gm.observe("nqsn_vs_nist", ts, s=128)
        ts += timedelta(minutes=1)
        before = gm.stream_e["nqsn_vs_nist"]
        gm.observe("nqsn_vs_nist", ts, missing=True)
        self.assertEqual(gm.stream_e["nqsn_vs_nist"], before)
        self.assertEqual(gm.streams["nqsn_vs_nist"].missing_count, 1)
        with self.assertRaises(ValueError):
            gm.observe("nqsn_vs_nist", ts, s=1)

    def test_matched_bits_helpers(self):
        self.assertEqual(evalue.matched_bits_from_bytes(b"\xff\x00"), 8)
        self.assertEqual(evalue.matched_bits_from_hex("ff00", "0f0f"), 8)
        self.assertEqual(evalue.matched_bits_from_hex("0000", "0000"), 16)
        with self.assertRaises(ValueError):
            evalue.matched_bits_from_hex("00", "0000")

    def test_stream_name_and_bits_validation(self):
        with self.assertRaises(ValueError):
            evalue.StreamMonitor("bogus_stream", 8)
        with self.assertRaises(ValueError):
            evalue.StreamMonitor("custom:x", 0)


# ------------------------------------------------------------------- TSA


def _tstinfo(digest: bytes, gen_time: str, accuracy=None):
    seq = [
        tsa._der_int(1),
        tsa._der_oid("2a0304"),                 # synthetic policy OID 1.2.3.4
        tsa._der_seq(
            tsa._der_seq(tsa._der_oid(tsa._OID_SHA256)),
            tsa._der_octets(digest),
        ),
        tsa._der_int(1234),
        tsa._tlv(0x18, gen_time.encode("ascii")),
    ]
    if accuracy is not None:
        seq.append(tsa._der_seq(*accuracy))
    return tsa._der_seq(*seq)


def _synthetic_tsr(digest: bytes, gen_time: str, accuracy=None,
                   status: int = 0) -> bytes:
    tst = _tstinfo(digest, gen_time, accuracy)
    encap = tsa._der_seq(
        tsa._der_oid("2a864886f70d0109100104"),  # id-ct-TSTInfo
        tsa._tlv(0xA0, tsa._der_octets(tst)),
    )
    signed_data = tsa._der_seq(
        tsa._der_int(3),
        tsa._der_set(),
        encap,
        tsa._der_set(),
    )
    token = tsa._der_seq(
        tsa._der_oid(tsa._OID_SIGNED_DATA),
        tsa._tlv(0xA0, signed_data),
    )
    return tsa._der_seq(tsa._der_seq(tsa._der_int(status)), token)


class TestTSA(unittest.TestCase):
    def test_build_tsq_structure(self):
        tsq = tsa.build_tsq(b"\x11" * 32, nonce=7)
        self.assertEqual(tsq[0], 0x30)
        # version 1 INTEGER + SHA-256 OID (2.16.840.1.101.3.4.2.1 = 608648016503040201) + certReq TRUE
        self.assertIn(b"\x02\x01\x01", tsq[:20])
        self.assertIn(bytes.fromhex("608648016503040201"), tsq)
        self.assertIn(b"\x01\x01\xff", tsq)
        # nonce present as INTEGER 7
        self.assertIn(b"\x02\x01\x07", tsq)
        # round-trips through the DER walker
        elems = tsa._parse_elem(tsq, 0)
        self.assertEqual(elems.tag, 0x30)

    def test_parse_tsr_seconds(self):
        digest = hashlib.sha256(b"payload").digest()
        tsr = _synthetic_tsr(digest, "20260101000000Z",
                             accuracy=[tsa._der_int(10)])
        res = tsa.parse_tsr(tsr)
        self.assertEqual(res["status"], 0)
        self.assertTrue(res["tstinfo_present"])
        self.assertEqual(res["message_imprint_hash_hex"], digest.hex())
        self.assertEqual(res["gen_time"], utc(2026, 1, 1))
        self.assertEqual(res["accuracy"], {"seconds": 10, "millis": 0,
                                           "micros": 0})
        self.assertTrue(res["accuracy_present"])
        self.assertEqual(res["effective_accuracy_sec"], 10.0)

    def test_parse_tsr_millis_micros(self):
        digest = b"\x22" * 32
        tsr = _synthetic_tsr(digest, "20260101000000Z",
                             accuracy=[
                                 tsa._der_int(0),
                                 tsa._tlv(0x80, (500).to_bytes(2, "big")),
                                 tsa._tlv(0x81, (250).to_bytes(2, "big")),
                             ])
        res = tsa.parse_tsr(tsr)
        self.assertEqual(res["accuracy"]["seconds"], 0)
        self.assertEqual(res["accuracy"]["millis"], 500)
        self.assertEqual(res["accuracy"]["micros"], 250)
        self.assertAlmostEqual(res["effective_accuracy_sec"], 0.50025)

    def test_parse_tsr_no_accuracy_defaults_1s(self):
        tsr = _synthetic_tsr(b"\x33" * 32, "20260101000000Z")
        res = tsa.parse_tsr(tsr)
        self.assertFalse(res["accuracy_present"])
        self.assertEqual(res["effective_accuracy_sec"], 1.0)

    def test_pre_issuance_pass_and_fail(self):
        digest = b"\x44" * 32
        gen = "20260101000000Z"
        tsr = _synthetic_tsr(digest, gen, accuracy=[tsa._der_int(10)])
        res = tsa.parse_tsr(tsr)
        exp = digest.hex()
        # genTime + 10s < target  -> OK (structural mode only; crypto mode MUST reject unsigned!)
        ok = tsa.verify_pre_issuance(
            res, exp, "2026-01-01T00:00:30+00:00", require_crypto=False)
        self.assertTrue(ok["pre_issuance_ok"])
        self.assertTrue(ok["verified"])
        # Unsigned synthetic TSR MUST FAIL under default require_crypto=True
        unsigned = tsa.verify_pre_issuance(
            tsr, exp, "2026-01-01T00:00:30+00:00", trusted_ca_pems=[], require_crypto=True)
        self.assertFalse(unsigned["crypto_verified"])
        self.assertFalse(unsigned["verified"])
        # genTime < target <= genTime + acc -> FAIL
        bad = tsa.verify_pre_issuance(
            res, exp, "2026-01-01T00:00:05+00:00", require_crypto=False)
        self.assertFalse(bad["pre_issuance_ok"])
        self.assertFalse(bad["verified"])
        # boundary: target exactly genTime + acc -> FAIL (strict <)
        edge = tsa.verify_pre_issuance(
            res, exp, "2026-01-01T00:00:10+00:00", require_crypto=False)
        self.assertFalse(edge["pre_issuance_ok"])
        # digest mismatch
        mm = tsa.verify_pre_issuance(
            res, (b"\x55" * 32).hex(), "2026-01-01T00:00:30+00:00", require_crypto=False)
        self.assertFalse(mm["verified"])
        self.assertFalse(mm["digest_match"])

    def test_pre_issuance_status1_ok(self):
        digest = b"\x66" * 32
        tsr = _synthetic_tsr(digest, "20260101000000Z", status=1)
        res = tsa.parse_tsr(tsr)
        ok = tsa.verify_pre_issuance(res, digest.hex(),
                                     "2026-01-01T00:01:00+00:00", require_crypto=False)
        self.assertTrue(ok["verified"])

    def test_real_freetsa_cms_signature_and_chain(self):
        repo_root = HERE.parent
        tsr_der = (HERE / "fixtures" / "freetsa-sample.tsr").read_bytes()
        meta = load_fixture("freetsa-sample.json")
        cas = tsa.load_trusted_tsa_cas(repo_root)
        extra = tsa.load_extra_tsa_certs(repo_root)
        res = tsa.verify_pre_issuance(
            tsr_der, meta["digest_hex"], "2030-01-01T00:00:00Z",
            trusted_ca_pems=cas, extra_certs_pem=extra, require_crypto=True,
        )
        self.assertTrue(res["verified"])
        self.assertTrue(res["crypto_verified"])
        self.assertTrue(res["crypto_detail"]["chain_verified"])
        self.assertTrue(res["crypto_detail"]["eku_time_stamping"])
        # Empty trusted CA list -> chain MUST fail
        untrusted = tsa.verify_pre_issuance(
            tsr_der, meta["digest_hex"], "2030-01-01T00:00:00Z",
            trusted_ca_pems=[], extra_certs_pem=extra, require_crypto=True,
        )
        self.assertFalse(untrusted["verified"])
        self.assertFalse(untrusted["crypto_verified"])

    def test_merkle_root_non_circular(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "archive").mkdir()
            (root / "signals").mkdir()
            (root / "state").mkdir()
            (root / "ledger").mkdir()
            (root / "archive" / "a1.json").write_text('{"x": 1}')
            (root / "signals" / "s1.json").write_text('{"y": 2}')
            (root / "state" / "EVALUES.json").write_text('{"z": 3}')
            (root / "state" / "ACK.json").write_text('{"ack": 1}')
            (root / "ledger" / "l1.json").write_text('{"tsa": 1}')

            r1 = tsa.compute_data_merkle_root(root)
            self.assertEqual(r1["leaf_count"], 3)

            # mutating ACK.json and ledger/** must NOT change the root
            (root / "state" / "ACK.json").write_text('{"ack": 999}')
            (root / "ledger" / "l1.json").write_text('{"tsa": 999}')
            (root / "ledger" / "l2.json").write_text('{"new": true}')
            r2 = tsa.compute_data_merkle_root(root)
            self.assertEqual(r1["data_merkle_root"], r2["data_merkle_root"])

            # mutating a covered input MUST change the root
            (root / "archive" / "a1.json").write_text('{"x": 2}')
            r3 = tsa.compute_data_merkle_root(root)
            self.assertNotEqual(r2["data_merkle_root"], r3["data_merkle_root"])

    def test_merkle_root_deterministic_and_empty(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self.assertEqual(
                tsa.compute_data_merkle_root(root)["leaf_count"], 0)
            (root / "archive").mkdir()
            (root / "archive" / "f.bin").write_bytes(b"abc")
            r1 = tsa.compute_data_merkle_root(root)
            r2 = tsa.compute_data_merkle_root(root)
            self.assertEqual(r1["data_merkle_root"], r2["data_merkle_root"])
            self.assertEqual(r1["leaf_count"], 1)



    def test_parse_tsr_extracts_nonce(self):
        tst = tsa._der_seq(
            tsa._der_int(1),
            tsa._der_oid("2a0304"),
            tsa._der_seq(
                tsa._der_seq(tsa._der_oid(tsa._OID_SHA256), tsa._der_null()),
                tsa._der_octets(b"\x22" * 32),
            ),
            tsa._der_int(42),
            tsa._tlv(0x18, b"20261209000000Z"),
            tsa._der_seq(tsa._der_int(1)),
            tsa._der_int(123456789012345),
        )
        encap = tsa._der_seq(tsa._der_oid(tsa._OID_TST_INFO), tsa._tlv(0xA0, tsa._der_octets(tst)))
        sd = tsa._der_seq(tsa._der_int(3), tsa._der_set(), encap, tsa._der_set())
        tsr = tsa._der_seq(tsa._der_seq(tsa._der_int(0)), tsa._der_seq(tsa._der_oid(tsa._OID_SIGNED_DATA), tsa._tlv(0xA0, sd)))
        parsed = tsa.parse_tsr(tsr)
        self.assertEqual(parsed["nonce"], 123456789012345)

    def test_verify_tsr_crypto_rejects_malformed_der_without_crashing(self):
        for bad in (b"", b"\x30\x03\x02\x01\x00", b"\x30\x80", b"not-der-at-all"):
            res = tsa.verify_tsr_crypto(bad, [])
            self.assertFalse(res["crypto_verified"])
            self.assertIsNotNone(res["reason"])

    def test_verify_tsr_crypto_rejects_sha1_and_missing_signing_cert(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
        from datetime import datetime, timedelta, timezone

        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TSA Root")])
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name).issuer_name(ca_name)
            .public_key(ca_key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(ca_key, hashes.SHA256())
        )
        tsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        tsa_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TSA")]))
            .issuer_name(ca_name).public_key(tsa_key.public_key()).serial_number(2)
            .not_valid_before(now).not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
            .sign(ca_key, hashes.SHA256())
        )
        ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
        tsa_der = tsa_cert.public_bytes(serialization.Encoding.DER)

        tst = tsa._der_seq(
            tsa._der_int(1), tsa._der_oid("2a0304"),
            tsa._der_seq(tsa._der_seq(tsa._der_oid(tsa._OID_SHA256), tsa._der_null()), tsa._der_octets(b"\x11" * 32)),
            tsa._der_int(1), tsa._tlv(0x18, b"20261209000000Z"),
        )
        tst_sha256 = hashlib.sha256(tst).digest()
        attr_ct = tsa._der_seq(tsa._der_oid(tsa._OID_CONTENT_TYPE), tsa._der_set(tsa._der_oid(tsa._OID_TST_INFO)))
        attr_md = tsa._der_seq(tsa._der_oid(tsa._OID_MESSAGE_DIGEST), tsa._der_set(tsa._der_octets(tst_sha256)))
        attrs_body = attr_ct + attr_md
        sig = tsa_key.sign(tsa._tlv(0x31, attrs_body), padding.PKCS1v15(), hashes.SHA256())
        sid = tsa._der_seq(tsa_cert.issuer.public_bytes(), tsa._der_int(tsa_cert.serial_number))
        dig_sha256 = tsa._der_seq(tsa._der_oid(tsa._OID_SHA256), tsa._der_null())
        sig_alg_sha256 = tsa._der_seq(tsa._der_oid("2a864886f70d01010b"), tsa._der_null())

        def wrap_sd(dig_alg, sig_alg, body_attrs, s_bytes):
            si = tsa._der_seq(tsa._der_int(1), sid, dig_alg, tsa._tlv(0xA0, body_attrs), sig_alg, tsa._der_octets(s_bytes))
            encap = tsa._der_seq(tsa._der_oid(tsa._OID_TST_INFO), tsa._tlv(0xA0, tsa._der_octets(tst)))
            sd = tsa._der_seq(tsa._der_int(3), tsa._der_set(dig_alg), encap, tsa._tlv(0xA0, tsa_der), tsa._der_set(si))
            return tsa._der_seq(tsa._der_seq(tsa._der_int(0)), tsa._der_seq(tsa._der_oid(tsa._OID_SIGNED_DATA), tsa._tlv(0xA0, sd)))

        # 1. Missing signingCertificateV2 -> rejected
        res_missing_sc = tsa.verify_tsr_crypto(wrap_sd(dig_sha256, sig_alg_sha256, attrs_body, sig), [ca_pem])
        self.assertFalse(res_missing_sc["crypto_verified"])
        self.assertEqual(res_missing_sc["reason"], "missing_signing_certificate_attr")

        # 2. Mismatched signingCertificateV2 hash -> rejected
        bad_sc_attr = tsa._der_seq(
            tsa._der_oid(tsa._OID_SIGNING_CERTIFICATE_V2),
            tsa._der_set(tsa._der_seq(tsa._der_seq(tsa._der_seq(tsa._der_octets(b"\xaa" * 32))))),
        )
        bad_attrs = attrs_body + bad_sc_attr
        bad_sig = tsa_key.sign(tsa._tlv(0x31, bad_attrs), padding.PKCS1v15(), hashes.SHA256())
        res_bad_sc = tsa.verify_tsr_crypto(wrap_sd(dig_sha256, sig_alg_sha256, bad_attrs, bad_sig), [ca_pem])
        self.assertFalse(res_bad_sc["crypto_verified"])
        self.assertEqual(res_bad_sc["reason"], "signing_certificate_mismatch")

        # 3. SHA-1 digestAlgorithm -> rejected
        dig_sha1 = tsa._der_seq(tsa._der_oid(tsa._OID_SHA1), tsa._der_null())
        res_sha1 = tsa.verify_tsr_crypto(wrap_sd(dig_sha1, sig_alg_sha256, bad_attrs, bad_sig), [ca_pem])
        self.assertFalse(res_sha1["crypto_verified"])
        self.assertEqual(res_sha1["reason"], "unsupported_digest_algorithm")

        # 4. signatureAlgorithm mismatch (sha512WithRSAEncryption vs SHA-256 digest) -> rejected
        sig_alg_sha512 = tsa._der_seq(tsa._der_oid("2a864886f70d01010d"), tsa._der_null())
        res_alg_mismatch = tsa.verify_tsr_crypto(wrap_sd(dig_sha256, sig_alg_sha512, bad_attrs, bad_sig), [ca_pem])
        self.assertFalse(res_alg_mismatch["crypto_verified"])
        self.assertEqual(res_alg_mismatch["reason"], "signature_digest_algorithm_mismatch")


class TestIngestErrors(unittest.TestCase):
    def test_fetch_nqsn_certificate_rejects_path_injection(self):
        from asi_receiver import ingest
        with self.assertRaises(ingest.PermanentFetchError):
            ingest.fetch_nqsn_certificate("../etc/passwd")

    def test_fetch_nist_time_records_cert_fetch_error_reason(self):
        from unittest.mock import patch
        from asi_receiver import ingest

        p13 = load_fixture("nqsn-703413.json")
        pulse = dict(p13["pulse"])
        pulse["uri"] = f"https://beacon.nist.gov/beacon/2.0/chain/{pulse['chainIndex']}/pulse/{pulse['pulseIndex']}"

        def fake_get_json(url):
            return {"pulse": pulse}

        def fake_get(url):
            raise ingest.TransientFetchError("NIST cert endpoint 503")

        with patch.object(ingest, "get_json", side_effect=fake_get_json), patch.object(ingest, "_get", side_effect=fake_get):
            res = ingest.fetch_nist_time(pulse["timeStamp"])
        self.assertFalse(res["verified"])
        self.assertIn("503", res["verification"]["reason"])


if __name__ == "__main__":
    unittest.main(verbosity=2)