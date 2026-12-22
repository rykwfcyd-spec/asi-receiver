"""End-to-end offline tests for ReceiverEngine, real CMS-signed TSA, strict target timestamps,
all 7 e-value streams, missing-slot accounting, Ed25519 key PoP, and full replay verify()."""
from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from asi_receiver import cli, codec, crypto, tsa, sender
from asi_receiver.engine import ReceiverEngine
from asi_receiver.ingest import TransientFetchError

HERE = Path(__file__).resolve().parent


def _make_ephemeral_tsa_pki():
    """Create a real ephemeral X.509 Root CA + TSA Signer cert (EKU=TIME_STAMPING)."""
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test TSA Root CA")])
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(1001)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    tsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    tsa_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test TSA Signer")])
    tsa_cert = (
        x509.CertificateBuilder()
        .subject_name(tsa_name)
        .issuer_name(ca_name)
        .public_key(tsa_key.public_key())
        .serial_number(2002)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    tsa_der = tsa_cert.public_bytes(serialization.Encoding.DER)
    return ca_pem, tsa_key, tsa_cert, tsa_der


def _build_signed_tsr(
    digest: bytes,
    gen_time: str,
    tsa_key: rsa.RSAPrivateKey,
    tsa_cert: x509.Certificate,
    tsa_der: bytes,
    acc_seconds: int = 1,
    status: int = 0,
) -> bytes:
    """Build a real cryptographically signed RFC 3161 TimeStampResp (CMS SignedData)."""
    tst = tsa._der_seq(
        tsa._der_int(1),
        tsa._der_oid("2a0304"),
        tsa._der_seq(
            tsa._der_seq(tsa._der_oid(tsa._OID_SHA256), tsa._der_null()),
            tsa._der_octets(digest),
        ),
        tsa._der_int(999),
        tsa._tlv(0x18, gen_time.encode("ascii")),
        tsa._der_seq(tsa._der_int(acc_seconds)),
    )
    tst_digest = hashlib.sha256(tst).digest()
    attr_ct = tsa._der_seq(
        tsa._der_oid("2a864886f70d010903"),
        tsa._der_set(tsa._der_oid(tsa._OID_TST_INFO)),
    )
    attr_md = tsa._der_seq(
        tsa._der_oid(tsa._OID_MESSAGE_DIGEST),
        tsa._der_set(tsa._der_octets(tst_digest)),
    )
    cert_sha256 = hashlib.sha256(tsa_der).digest()
    attr_sc2 = tsa._der_seq(
        tsa._der_oid(tsa._OID_SIGNING_CERTIFICATE_V2),
        tsa._der_set(tsa._der_seq(tsa._der_seq(tsa._der_seq(tsa._der_octets(cert_sha256))))),
    )
    attrs_body = attr_ct + attr_md + attr_sc2
    signed_attrs_set = tsa._tlv(0x31, attrs_body)
    sig = tsa_key.sign(signed_attrs_set, padding.PKCS1v15(), hashes.SHA256())

    issuer_der = tsa_cert.issuer.public_bytes()
    sid = tsa._der_seq(issuer_der, tsa._der_int(tsa_cert.serial_number))
    dig_alg = tsa._der_seq(tsa._der_oid(tsa._OID_SHA256), tsa._der_null())
    sig_alg = tsa._der_seq(tsa._der_oid("2a864886f70d01010b"), tsa._der_null())
    signer_info = tsa._der_seq(
        tsa._der_int(1),
        sid,
        dig_alg,
        tsa._tlv(0xA0, attrs_body),
        sig_alg,
        tsa._der_octets(sig),
    )
    encap = tsa._der_seq(
        tsa._der_oid(tsa._OID_TST_INFO),
        tsa._tlv(0xA0, tsa._der_octets(tst)),
    )
    signed_data = tsa._der_seq(
        tsa._der_int(3),
        tsa._der_set(dig_alg),
        encap,
        tsa._tlv(0xA0, tsa_der),
        tsa._der_set(signer_info),
    )
    token = tsa._der_seq(tsa._der_oid(tsa._OID_SIGNED_DATA), tsa._tlv(0xA0, signed_data))
    return tsa._der_seq(tsa._der_seq(tsa._der_int(status)), token)


# Synthetic signed beacon pairs are test-only, never part of the live ledger.
_BEACON_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_BEACON_NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test-only beacon")])
_BEACON_CERT = (x509.CertificateBuilder().subject_name(_BEACON_NAME).issuer_name(_BEACON_NAME)
    .public_key(_BEACON_KEY.public_key()).serial_number(3456)
    .not_valid_before(datetime(2026,1,1,tzinfo=timezone.utc))
    .not_valid_after(datetime(2031,1,1,tzinfo=timezone.utc))
    .sign(_BEACON_KEY, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
_BEACON_ID = hashlib.sha512(_BEACON_CERT).hexdigest()

_NIST_ID = hashlib.sha512(x509.load_pem_x509_certificate(
    _BEACON_CERT).public_bytes(serialization.Encoding.DER)).hexdigest()


def _sign_pair(result, host):
    import copy
    p = result["pulse"]
    p["certificateId"] = _NIST_ID if host == "beacon.nist.gov" else _BEACON_ID
    prev = copy.deepcopy(p)
    prev["pulseIndex"] -= 1
    prev["uri"] = f"https://{host}/beacon/2.0/chain/{p['chainIndex']}/pulse/{prev['pulseIndex']}"
    prev["timeStamp"] = (datetime.fromisoformat(p["timeStamp"].replace("Z","+00:00")) - timedelta(minutes=1)).isoformat(timespec="milliseconds").replace("+00:00","Z")
    prev["precommitmentValue"] = hashlib.sha512(bytes.fromhex(p["localRandomValue"])).hexdigest()
    def sign(x):
        msg = crypto.message(x, host)
        sig = _BEACON_KEY.sign(msg, padding.PKCS1v15(), hashes.SHA512())
        x["signatureValue"] = sig.hex()
        x["outputValue"] = hashlib.sha512(msg+sig).hexdigest()
    sign(prev)
    for link in p["listValues"]:
        if link["type"] == "previous":
            link.update(uri=prev["uri"], value=prev["outputValue"])
    sign(p)
    result.update(previous=prev, certificate_pem=_BEACON_CERT.decode("ascii"),
                  previous_certificate_pem=_BEACON_CERT.decode("ascii"))
    return result

def _pin_test_beacon(root):
    path = root / "trust" / "roots.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"sources": {s: {"certificate": {"trusted_certificate_ids": [_NIST_ID if s == "nist" else _BEACON_ID]}} for s in ("nqsn","nist")}}))

def _mock_nqsn_result(day_utc: date, wire: bytes, pulse_idx: int = 100) -> dict:
    ts = f"{day_utc.isoformat()}T16:00:00.000Z"
    return _sign_pair({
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
    }, "quantum-entropy.sg")


def _mock_nist_result(target_iso: str, randomness: bytes, pulse_idx: int = 500) -> dict:
    ts = target_iso if target_iso.endswith(".000Z") else target_iso.replace("Z", ".000Z")
    return _sign_pair({
        "source": "nist",
        "target_iso": ts,
        "pulse": {
            "uri": f"https://beacon.nist.gov/beacon/2.0/chain/2/pulse/{pulse_idx}",
            "version": "2.0",
            "cipherSuite": 0,
            "period": 60000,
            "chainIndex": 2,
            "pulseIndex": pulse_idx,
            "timeStamp": ts,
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
    }, "beacon.nist.gov")


class TestEngineStateMachine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca_pem, cls.tsa_key, cls.tsa_cert, cls.tsa_der = _make_ephemeral_tsa_pki()

    def test_transient_error_stays_pending_until_deadline_then_expires_and_counts_missing(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            day = date(2026, 12, 10)

            def failing_fetch(_day):
                raise TransientFetchError("temporary network outage")

            engine = ReceiverEngine(
                root,
                nqsn_fetch=failing_fetch,
                process_nist=False,
                process_drand=False,
                use_tsa=False,
            )
            res1 = engine.process_nqsn_day(day, datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc))
            self.assertEqual(res1["status"], "PENDING")
            self.assertFalse(engine.nqsn_slot_path(day).exists())
            self.assertFalse(engine.nqsn_expired_path(day).exists())

            rep = engine.run_cycle(days=[day], now=datetime(2026, 12, 12, 0, 0, tzinfo=timezone.utc))
            self.assertEqual(rep["nqsn_slots"][0]["status"], "EXPIRED_MISSING")
            self.assertTrue(engine.nqsn_expired_path(day).exists())
            ev = json.loads((root / "state" / "EVALUES.json").read_text(encoding="utf-8"))
            self.assertEqual(ev["streams"]["nqsn_marginal"]["missing_count"], 1)
            self.assertTrue(engine.verify()["ok"])

    def test_offline_contact_real_quicknet_target(self):
        # Historical target, synthetic carrier/TSA. No live prediction.
        path = HERE.parent / "archive/drand/round-35031752.json"
        pulse = json.loads(path.read_text())["pulse"]
        start = date(2026, 12, 18)
        prefix = bytes.fromhex(pulse["randomness"])[:11]
        contact = sender.contact(start, prefix)
        self.assertEqual(contact["target"]["round"], pulse["round"])
        wire = bytes.fromhex(contact["frames"][0]["wire_hex"])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _pin_test_beacon(root)
            def stamp(digest):
                return _build_signed_tsr(digest, "20261219010000Z", self.tsa_key,
                                         self.tsa_cert, self.tsa_der, acc_seconds=5)
            engine = ReceiverEngine(
                root, nqsn_fetch=lambda d: _mock_nqsn_result(d, wire),
                drand_fetch=lambda r: {"pulse": pulse, "verified": True},
                tsa_requester=stamp, tsa_cas=[self.ca_pem], tsa_extra_certs=[],
                process_nist=False, process_drand=False, use_tsa=True)
            first = engine.run_cycle(days=[start], now=datetime(2026,12,19,1,tzinfo=timezone.utc))
            self.assertEqual(len(first["foresight_new"]), 1)
            result = engine.run_cycle(days=[], now=datetime(2026,12,22,1,tzinfo=timezone.utc))
            self.assertEqual(result["foresight_resolved"][0]["status"], "foresight_verified")
            self.assertEqual(json.loads((root / "state/ACK.json").read_text())["open_foresight"], [])
            replay = engine.verify()
            self.assertTrue(replay["ok"], replay)

    def test_sender_short_loss_correction_and_conflict(self):
        start = date(2026, 12, 22)
        data = b"123456789abcd"
        frames = sender.plan(start, "drand", 7, data)["frames"]
        self.assertEqual(frames[-1]["utc"], "2026-12-23T00:17:00Z")
        def decode(f):
            wire = bytearray.fromhex(f["wire_hex"])
            wire[0] ^= 1
            return codec.decode_frame(f["profile"], bytes(wire))
        got = [decode(frames[i]) for i in (4, 0, 0, 2)]
        ack = {"stream_status": {"7": codec.stream_feedback(got)}}
        retry = sender.plan(start + timedelta(days=2), "drand", 7, data, ack, True)
        self.assertEqual([f["chunk_idx"] for f in retry["frames"]], [1, 3])
        got.extend(map(decode, retry["frames"]))
        self.assertEqual(codec.assemble_stream(got)["streams"][0]["data"], data)
        with self.assertRaises(ValueError):
            sender.plan(start, "drand", 7, b"x"+data[1:], ack, True)
        got.append(dict(got[0], data=b"x"))
        self.assertEqual(codec.stream_feedback(got)["status"], "conflict")
        for bad in (b"", bytes(766)):
            with self.assertRaises(ValueError):
                sender.plan(start, "drand", 7, bad)

    def test_nist_der_pin_and_pem_wrapping(self):
        pulse = _mock_nist_result("2026-12-10T16:00:00Z", bytes(64))["pulse"]
        pem = _BEACON_CERT.replace(b"\n", b"\r\n")
        self.assertEqual(crypto.nist_certificate_id(pem), _NIST_ID)
        for pin in (_NIST_ID, _BEACON_ID):
            result = crypto.verify_beacon20_pulse(pulse, pem, "beacon.nist.gov", [pin])
            self.assertTrue(result["certificate_der_hash_valid"])
            self.assertEqual(result["verified"], pin == _NIST_ID)

    def test_bit_budget_multiday_stream_and_replay(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _pin_test_beacon(root)
            def fetch(day):
                idx = day.day - 10
                body = (b"a" * 12, b"bc")[idx]
                wire = codec.encode_frame("RS-512", codec.STREAM_CHUNK,
                                          bytes([0, 1, 0, idx, 0, 2]) + body)
                return _mock_nqsn_result(day, wire, pulse_idx=700010 + idx)
            engine = ReceiverEngine(root, nqsn_fetch=fetch, process_nist=False,
                                    process_drand=False, use_tsa=False)
            for day, bits in [(10, 0), (11, 112), (11, 112)]:
                now = datetime(2026, 12, day + 1, 1, tzinfo=timezone.utc)
                report = engine.run_cycle(days=[date(2026, 12, day)], now=now)
                ack = json.loads((root / "state/ACK.json").read_text())
                retry = sender.plan(date(2026, 12, 14), "nqsn", 1, b"a"*12+b"bc", ack, True)
                self.assertEqual([f["chunk_idx"] for f in retry["frames"]], [1] if day == 10 else [])
                budget = report["bit_budget"]
                last = (root / "state" / "RUNLOG.jsonl").read_text().splitlines()[-1]
                self.assertEqual(json.loads(last)["report"]["bit_budget"], budget)
                self.assertEqual(budget["raw_bits"], 512 * (day - 9))
                self.assertEqual(budget["stream_upper_bits"], 96 * (day - 9))
                self.assertEqual(budget["assembled_bits"], bits)
            ack["stream_status"]["1"]["sha256"] = "00" * 32
            (root / "state/ACK.json").write_text(json.dumps(ack))
            replay = engine.verify()
            self.assertIn("ACK stream feedback differs", str(replay))

    def test_all_7_streams_and_drand_ahead_of_delayed_nqsn_no_crash(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _pin_test_beacon(root)
            drand_sample = json.loads((HERE / "fixtures" / "drand-quicknet-sample.json").read_text(encoding="utf-8"))
            d1, d2 = date(2026, 12, 10), date(2026, 12, 11)
            engine = ReceiverEngine(
                root,
                nqsn_fetch=lambda d: _mock_nqsn_result(d, bytes([d.day]) * 64, pulse_idx=700000 + d.day),
                nist_fetch=lambda iso: _mock_nist_result(iso, bytes([0x33]) * 64, pulse_idx=800000),
                drand_fetch=lambda _r: {"source": "drand-quicknet", "pulse": drand_sample, "verified": True},
                process_nist=True,
                process_drand=True,
                use_tsa=False,
            )
            # Run cycle 1: drand is from 2026-12-06 (or later), then delayed NQSN/NIST days run -> NO timestamp crash!
            engine.run_cycle(days=[d1], now=datetime(2026, 12, 11, 1, 0, tzinfo=timezone.utc))
            report = engine.run_cycle(days=[d2], now=datetime(2026, 12, 12, 1, 0, tzinfo=timezone.utc))
            self.assertEqual(report["bit_budget"], {
                "verified_slots": {"nqsn": 2, "nist": 2, "drand": 1},
                "raw_bits": 2304, "stream_upper_bits": 408, "assembled_bits": 0,
            })
            ev = json.loads((root / "state" / "EVALUES.json").read_text(encoding="utf-8"))
            self.assertEqual(ev["streams"]["nqsn_marginal"]["update_count"], 2)
            self.assertEqual(ev["streams"]["nist_marginal"]["update_count"], 2)
            self.assertEqual(ev["streams"]["nqsn_vs_nist"]["update_count"], 2)
            self.assertEqual(ev["streams"]["nqsn_lag_1d"]["update_count"], 1)
            self.assertEqual(ev["streams"]["drand_marginal"]["update_count"], 1)
            vrep = engine.verify()
            self.assertTrue(vrep["ok"], vrep["errors"])

    def test_closed_loop_cms_signed_foresight_and_ed25519_pop_authenticates_key(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _pin_test_beacon(root)
            priv = ed25519.Ed25519PrivateKey.generate()
            key_bytes = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            kid = crypto.derive_key_id(1, key_bytes)

            target_iso = "2026-12-20T00:00:00Z"
            target_epoch = codec.iso_to_epoch_min(target_iso)
            target_rand = bytes.fromhex("ab" * 11 + "00" * 53)

            wires = {
                date(2026, 12, 10): codec.encode_frame("RS-512", codec.KEY_REGISTER, kid.to_bytes(2, "big") + bytes([1, 0]) + key_bytes[0:14]),
                date(2026, 12, 11): codec.encode_frame("RS-512", codec.KEY_REGISTER, kid.to_bytes(2, "big") + bytes([1, 1]) + key_bytes[14:28]),
                date(2026, 12, 12): codec.encode_frame("RS-512", codec.KEY_REGISTER, kid.to_bytes(2, "big") + bytes([1, 2]) + key_bytes[28:32]),
                date(2026, 12, 13): codec.encode_frame(
                    "RS-512",
                    codec.FORESIGHT_COMMIT,
                    kid.to_bytes(2, "big") + bytes([2]) + target_epoch.to_bytes(4, "big") + target_rand[:11],
                ),
            }

            def signed_tsa(digest: bytes) -> bytes:
                return _build_signed_tsr(digest, "20261214000000Z", self.tsa_key, self.tsa_cert, self.tsa_der, acc_seconds=5)

            engine = ReceiverEngine(
                root,
                nqsn_fetch=lambda d: _mock_nqsn_result(d, wires[d], pulse_idx=700000 + d.day),
                nist_fetch=lambda iso: _mock_nist_result(iso, target_rand),
                tsa_requester=signed_tsa,
                tsa_cas=[self.ca_pem],
                tsa_extra_certs=[],
                process_nist=False,
                process_drand=False,
                use_tsa=True,
            )
            for d in sorted(wires):
                rep1 = engine.run_cycle(days=[d], now=datetime.combine(d+timedelta(days=1), datetime.min.time(), timezone.utc)+timedelta(hours=1))
            self.assertTrue((root / "signals" / "keys" / f"{kid:04x}.json").exists())

            rep2 = engine.run_cycle(days=[date(2026, 12, 13)], now=datetime(2026, 12, 20, 1, 0, tzinfo=timezone.utc))
            self.assertEqual(rep2["foresight_resolved"][0]["status"], "foresight_verified")

            key_path = root / "signals" / "keys" / f"{kid:04x}.json"
            krec = json.loads(key_path.read_text(encoding="utf-8"))
            self.assertEqual(krec["status"], "foresight_verified")
            self.assertTrue(krec["key_id_binding_valid"])

            # Ed25519 Proof-of-Possession promotes key -> owner_authenticated
            cid = krec["resolution_file"].replace("-resolution.json", "")
            crec = json.loads((root / "signals" / "foresight" / f"{cid}.json").read_text(encoding="utf-8"))
            pop_sig = priv.sign(b"ASI6-POP:" + key_bytes + bytes.fromhex(crec["digest_sha256_hex"]))
            self.assertFalse(engine.verify_key_ownership(kid, ("00" * 64)))
            self.assertTrue(engine.verify_key_ownership(kid, pop_sig.hex()))
            self.assertEqual(json.loads(key_path.read_text(encoding="utf-8"))["status"], "owner_authenticated")

            # Refresh ACK after PoP update and run full replay verify()
            engine.run_cycle(days=[date(2026, 12, 13)], now=datetime(2026, 12, 20, 2, 0, tzinfo=timezone.utc))
            vrep = engine.verify()
            self.assertTrue(vrep["ok"], vrep["errors"])

    def test_target_timestamp_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _pin_test_beacon(root)
            target_iso = "2026-12-20T03:15:00Z"
            target_epoch = codec.iso_to_epoch_min(target_iso)
            target_rand = bytes.fromhex("ee" * 11 + "00" * 53)
            wire = codec.encode_frame(
                "RS-512",
                codec.FORESIGHT_COMMIT,
                (0).to_bytes(2, "big") + bytes([1]) + target_epoch.to_bytes(4, "big") + target_rand[:11],
            )
            # NQSN time fetcher erroneously returns 16:00Z instead of 03:15Z -> MUST BE REJECTED!
            wrong_pulse = _mock_nqsn_result(date(2026, 12, 20), target_rand, pulse_idx=720000)
            engine = ReceiverEngine(
                root,
                nqsn_fetch=lambda d: _mock_nqsn_result(d, wire, pulse_idx=700013),
                nqsn_time_fetch=lambda _iso: wrong_pulse,
                tsa_requester=lambda d: _build_signed_tsr(d, "20261214000000Z", self.tsa_key, self.tsa_cert, self.tsa_der),
                tsa_cas=[self.ca_pem],
                tsa_extra_certs=[],
                process_nist=False,
                process_drand=False,
                use_tsa=True,
            )
            engine.run_cycle(days=[date(2026, 12, 13)], now=datetime(2026, 12, 14, 1, 0, tzinfo=timezone.utc))
            rep2 = engine.run_cycle(days=[date(2026, 12, 13)], now=datetime(2026, 12, 20, 4, 0, tzinfo=timezone.utc))
            self.assertEqual(rep2["foresight_resolved"][0]["status"], "target_timestamp_mismatch")

    def test_late_tsa_accuracy_blocks_key_promotion(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _pin_test_beacon(root)
            key_bytes = bytes(range(32))
            kid = crypto.derive_key_id(1, key_bytes)
            target_iso = "2026-12-20T00:00:00Z"
            target_epoch = codec.iso_to_epoch_min(target_iso)
            target_rand = bytes.fromhex("cd" * 11 + "00" * 53)
            wires = {
                date(2026, 12, 10): codec.encode_frame("RS-512", codec.KEY_REGISTER, kid.to_bytes(2, "big") + bytes([1, 0]) + key_bytes[0:14]),
                date(2026, 12, 11): codec.encode_frame("RS-512", codec.KEY_REGISTER, kid.to_bytes(2, "big") + bytes([1, 1]) + key_bytes[14:28]),
                date(2026, 12, 12): codec.encode_frame("RS-512", codec.KEY_REGISTER, kid.to_bytes(2, "big") + bytes([1, 2]) + key_bytes[28:32]),
                date(2026, 12, 13): codec.encode_frame(
                    "RS-512",
                    codec.FORESIGHT_COMMIT,
                    kid.to_bytes(2, "big") + bytes([2]) + target_epoch.to_bytes(4, "big") + target_rand[:11],
                ),
            }
            engine = ReceiverEngine(
                root,
                nqsn_fetch=lambda d: _mock_nqsn_result(d, wires[d], pulse_idx=710000 + d.day),
                nist_fetch=lambda iso: _mock_nist_result(iso, target_rand),
                tsa_requester=lambda d: _build_signed_tsr(d, "20261219235955Z", self.tsa_key, self.tsa_cert, self.tsa_der, acc_seconds=10),
                tsa_cas=[self.ca_pem],
                tsa_extra_certs=[],
                process_nist=False,
                process_drand=False,
                use_tsa=True,
            )
            for d in sorted(wires):
                engine.run_cycle(days=[d], now=datetime.combine(d+timedelta(days=1), datetime.min.time(), timezone.utc)+timedelta(hours=1))
            rep2 = engine.run_cycle(days=[date(2026, 12, 13)], now=datetime(2026, 12, 20, 1, 0, tzinfo=timezone.utc))
            self.assertEqual(rep2["foresight_resolved"][0]["status"], "tsr_pre_issuance_failed")
            self.assertEqual(json.loads((root / "signals" / "keys" / f"{kid:04x}.json").read_text(encoding="utf-8"))["status"], "assembled")

    def test_late_success_is_missing_without_fetch(self):
        with tempfile.TemporaryDirectory() as td:
            def unexpected(*args):
                self.fail("network fetch outside registration window")
            eng = ReceiverEngine(td, nqsn_fetch=unexpected, nist_fetch=unexpected, use_tsa=False, process_drand=False)
            d = date(2026,12,10)
            for fn in (eng.process_nqsn_day, eng.process_nist_day):
                self.assertEqual(fn(d, datetime(2026,12,10,15,tzinfo=timezone.utc))["status"], "PENDING")
                self.assertEqual(fn(d, datetime(2026,12,12,0,tzinfo=timezone.utc))["status"], "EXPIRED_MISSING")

    def test_missing_certificate_and_fabricated_frame_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _pin_test_beacon(root)
            d = date(2026,12,10)
            e = ReceiverEngine(root, nqsn_fetch=lambda day: _mock_nqsn_result(day, b"\x42"*64),
                               use_tsa=False, process_nist=False, process_drand=False)
            e.run_cycle(days=[d], now=datetime(2026,12,11,1,tzinfo=timezone.utc))
            self.assertTrue(e.verify()["ok"])
            p = e.nqsn_slot_path(d)
            data = json.loads(p.read_text())
            del data["certificate_pem"]
            p.write_text(json.dumps(data))
            self.assertTrue(any("missing signed pulse" in x for x in e.verify()["errors"]))
            wire = codec.encode_frame("RS-512", codec.STREAM_CHUNK, b"\x00\x01\x00\x00\x00\x01X")
            (root / "signals" / "rejections" / f"nqsn-{d.isoformat()}.json").unlink()
            e.decode_pulse_frames("nqsn", d.isoformat(), wire, "RS-512", datetime(2026,12,11,1,tzinfo=timezone.utc))
            self.assertTrue(any("not derived from archived pulse" in x for x in e.verify()["errors"]))

    def test_scheduled_outage_catches_up_without_backdating(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            def failing_fetch(_):
                raise TransientFetchError("offline")
            e = ReceiverEngine(root,nqsn_fetch=failing_fetch,nist_fetch=failing_fetch,
                process_drand=False,use_tsa=False)
            e.run_cycle(now=datetime(2026,12,11,12,tzinfo=timezone.utc))
            self.assertTrue(e.nqsn_expired_path(date(2026,12,7)).exists())
            self.assertTrue(e.nqsn_expired_path(date(2026,12,9)).exists())
            self.assertFalse(e.nqsn_expired_path(date(2026,12,10)).exists())
            self.assertTrue(e.verify()["ok"])
            e.run_cycle(now=datetime(2026,12,13,12,tzinfo=timezone.utc))
            self.assertTrue(e.nqsn_expired_path(date(2026,12,11)).exists())
            self.assertTrue(e.verify()["ok"])

    def test_historical_ledger_manifest_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            e = ReceiverEngine(root,use_tsa=False,process_nist=False,process_drand=False)
            e.run_cycle(days=[],now=datetime(2026,12,11,12,tzinfo=timezone.utc))
            self.assertTrue(e.verify()["ok"])
            p = next((root/"ledger").rglob("merkle-*.json"))
            r = json.loads(p.read_text())
            r["data_merkle_root"] = "00"*32
            p.write_text(json.dumps(r))
            self.assertTrue(any("historical ledger manifest root mismatch" in x for x in e.verify()["errors"]))

    def test_cli_selftest_and_vectors(self):
        repo_root = Path(__file__).resolve().parents[1]
        res = cli.run_selftest(repo_root)
        self.assertTrue(res["ok"])
        self.assertEqual(res["checks"]["drand_bls12381_fixture"], "ok")
        self.assertEqual(res["checks"]["freetsa_cms_fixture"], "ok")
        self.assertEqual(res["checks"]["nqsn_signed_fixtures"], "ok")
        self.assertEqual(len(cli.generate_vectors()), 7)



    def test_untrusted_beacon_cert_rejected_in_ingest_and_verify(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Pin a different cert ID so _BEACON_ID is untrusted
            tdir = root / "trust"
            tdir.mkdir(parents=True, exist_ok=True)
            (tdir / "roots.json").write_text(json.dumps({
                "sources": {s: {"certificate": {"trusted_certificate_ids": ["aa" * 64]}} for s in ("nqsn", "nist")}
            }), encoding="utf-8")

            d = date(2026, 12, 10)
            engine = ReceiverEngine(
                root,
                nqsn_fetch=lambda day: _mock_nqsn_result(day, b"\x11" * 64, pulse_idx=700010),
                nist_fetch=lambda iso: _mock_nist_result(iso, b"\x22" * 64, pulse_idx=800010),
                process_drand=False,
                use_tsa=False,
            )
            rep = engine.run_cycle(days=[d], now=datetime(2026, 12, 11, 1, 0, tzinfo=timezone.utc))
            self.assertEqual(rep["bit_budget"]["raw_bits"], 0)
            self.assertEqual(rep["nqsn_slots"][0]["status"], "PENDING")
            self.assertEqual(rep["nist_slots"][0]["status"], "PENDING")
            self.assertFalse(engine.nqsn_slot_path(d).exists())
            self.assertFalse(engine.nist_slot_path(d).exists())

            runlog = [json.loads(line) for line in (root / "state" / "RUNLOG.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
            events = [r.get("event") for r in runlog]
            self.assertIn("nqsn_untrusted_certificate", events)
            self.assertIn("nist_untrusted_certificate", events)

            # Even if an unpinned record is manually placed in archive/, verify() must reject it
            bad_rec = {
                "schema": "asi-receiver.v6/archive",
                "source": "nqsn",
                "status": "VERIFIED",
                "day": d.isoformat(),
                "fetched_utc": "2026-12-11T01:00:00.000Z",
                **_mock_nqsn_result(d, b"\x11" * 64, pulse_idx=700010),
            }
            engine.nqsn_slot_path(d).parent.mkdir(parents=True, exist_ok=True)
            engine.nqsn_slot_path(d).write_text(json.dumps(bad_rec), encoding="utf-8")
            vrep = engine.verify()
            self.assertFalse(vrep["ok"])
            self.assertTrue(any("invalid pulse signature" in err for err in vrep["errors"]))

    def test_nist_unverified_logs_warning_and_runlog_includes_nist_slots(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _pin_test_beacon(root)
            d = date(2026, 12, 10)

            def unverified_nist(_iso):
                return {
                    "source": "nist",
                    "verified": False,
                    "verification": {"verified": False, "certificate_available": False, "reason": "HTTP 503 for cert"},
                    "pair_check": None,
                }

            engine = ReceiverEngine(
                root,
                nqsn_fetch=lambda day: _mock_nqsn_result(day, b"\x42" * 64, pulse_idx=700010),
                nist_fetch=unverified_nist,
                process_nist=True,
                process_drand=False,
                use_tsa=False,
            )
            rep = engine.run_cycle(days=[d], now=datetime(2026, 12, 11, 1, 0, tzinfo=timezone.utc))
            self.assertEqual(rep["nist_slots"][0]["status"], "PENDING")
            self.assertEqual(rep["nist_slots"][0]["detail"], "HTTP 503 for cert")

            runlog = [json.loads(line) for line in (root / "state" / "RUNLOG.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
            warn_events = [r for r in runlog if r.get("event") == "nist_pulse_unverified"]
            self.assertEqual(len(warn_events), 1)
            self.assertEqual(warn_events[0]["verification"]["reason"], "HTTP 503 for cert")
            cycle_events = [r for r in runlog if r.get("event") == "run_cycle"]
            self.assertEqual(len(cycle_events), 1)
            self.assertIn("nist_slots", cycle_events[0]["report"])
            self.assertEqual(cycle_events[0]["report"]["nist_slots"][0]["status"], "PENDING")


if __name__ == "__main__":
    unittest.main()
