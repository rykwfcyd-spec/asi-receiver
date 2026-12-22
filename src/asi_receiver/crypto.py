"""Cryptographic pulse verification for ASI Receiver v6.

Beacon 2.0 (NQSN quantum-entropy.sg / NIST beacon.nist.gov):
  exact binary serialization and RSA PKCS#1 v1.5 + SHA-512 verification as
  implemented in /workspace/asi-receiver/audit/auth.py.  The only generalization
  over the audit reference is that the canonical `uri` host is taken from the
  `expected_host` argument instead of being hardcoded, so both
  quantum-entropy.sg and beacon.nist.gov pulses verify with the same code.

drand quicknet (chain 52db9ba7...4e971):
  format validation only (offline, deterministic): round, 64-hex randomness,
  signature, and the deterministic timestamp rule
  time = 1692803367 + (round - 1) * 3.

All payloads are handled as inert hex data; nothing is executed.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.exceptions import InvalidSignature
    _CRYPTO_AVAILABLE = True
    _CRYPTO_IMPORT_ERROR = None
except ImportError as exc:  # pragma: no cover
    _CRYPTO_AVAILABLE = False
    _CRYPTO_IMPORT_ERROR = exc

DRAND_GENESIS = 1692803367
DRAND_PERIOD = 3
DRAND_CHAIN_HASH = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"

_HEX_RE = re.compile(r"[0-9a-fA-F]+")


def _require_crypto():
    if not _CRYPTO_AVAILABLE:
        raise RuntimeError(
            "the 'cryptography' package is required for Beacon 2.0 "
            f"verification ({_CRYPTO_IMPORT_ERROR})")


def raw(s, n=None):
    if not isinstance(s, str) or not _HEX_RE.fullmatch(s) or len(s) % 2:
        raise ValueError("hex")
    b = bytes.fromhex(s)
    if n is not None and len(b) != n:
        raise ValueError("hex length")
    return b


def u(x, n):
    if type(x) is not int or not 0 <= x < 1 << (8 * n):
        raise ValueError("integer")
    return x.to_bytes(n, "big")


def lp(b):
    return u(len(b), 4) + b


def _uri_for(host: str, chain_index: int, pulse_index: int) -> str:
    return f"https://{host}/beacon/2.0/chain/{chain_index}/pulse/{pulse_index}"


def message(p, expected_host: str | None = None):
    """Canonical signed byte string for a Beacon 2.0 pulse (audit/auth.py)."""
    if p["version"] != "2.0" or p["cipherSuite"] != 0 or p["period"] != 60000 \
            or p["statusCode"] != 0:
        raise ValueError("unsupported pulse")
    if p["chainIndex"] < 1 or p["pulseIndex"] < 1:
        raise ValueError("identity")
    host = expected_host or "quantum-entropy.sg"
    if p["uri"] != _uri_for(host, p["chainIndex"], p["pulseIndex"]):
        raise ValueError("identity")
    t = datetime.fromisoformat(p["timeStamp"].replace("Z", "+00:00"))
    if not p["timeStamp"].endswith("Z") or t.second or t.microsecond:
        raise ValueError("timestamp")
    refs = p["listValues"]
    types = ["previous", "hour", "day", "month", "year"]
    if len(refs) != 5 or {r["type"] for r in refs} != set(types):
        raise ValueError("references")
    links = {r["type"]: r["value"] for r in refs}
    e = p["external"]
    return b"".join([
        lp(p["uri"].encode()),
        lp(p["version"].encode()),
        u(p["cipherSuite"], 4),
        u(p["period"], 4),
        lp(raw(p["certificateId"], 64)),
        u(p["chainIndex"], 8),
        u(p["pulseIndex"], 8),
        lp(p["timeStamp"].encode()),
        lp(raw(p["localRandomValue"], 64)),
        lp(raw(e["sourceId"], 64)),
        u(e["statusCode"], 4),
        lp(raw(e["value"], 64)),
        *(lp(raw(links[k], 64)) for k in types),
        lp(raw(p["precommitmentValue"], 64)),
        u(p["statusCode"], 4),
    ])


def load_trusted_cert_ids(repo_root: Path | str | None = None) -> dict[str, frozenset[str]]:
    """Load pinned Beacon 2.0 certificate SHA-512 IDs per source from trust/roots.json."""
    root = Path(repo_root) if repo_root is not None else Path(__file__).resolve().parents[2]
    policy = root / "trust" / "roots.json"
    out: dict[str, frozenset[str]] = {"nqsn": frozenset(), "nist": frozenset()}
    if not policy.is_file():
        return out
    try:
        data = json.loads(policy.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return out
    sources = data.get("sources") or {}
    for src in ("nqsn", "nist"):
        cfg = (sources.get(src) or {}).get("certificate") or {}
        pins: set[str] = set()
        for cid in cfg.get("trusted_certificate_ids") or ():
            if isinstance(cid, str) and cid.strip():
                pins.add(cid.strip().lower())
        single = cfg.get("certificate_id_sha512_of_pem")
        if isinstance(single, str) and single.strip():
            pins.add(single.strip().lower())
        out[src] = frozenset(pins)
    return out


def nist_certificate_id(pem: bytes) -> str:
    """NIST identifies the DER certificate independently of PEM wrapping."""
    _require_crypto()
    return x509.load_pem_x509_certificate(pem).fingerprint(hashes.SHA512()).hex()


def verify_beacon20_pulse(
    pulse,
    cert_pem,
    expected_host,
    trusted_cert_ids=(),
    *,
    require_trusted_cert: bool = True,
) -> dict:
    """Verify one Beacon 2.0 pulse against a PEM certificate.

    expected_host must be 'quantum-entropy.sg' (nqsn) or 'beacon.nist.gov' (nist);
    the pulse uri is checked against it.  When require_trusted_cert=True (default),
    the certificate's SHA-512 ID must also be present in trusted_cert_ids.
    """
    _require_crypto()
    if expected_host not in ("quantum-entropy.sg", "beacon.nist.gov"):
        raise ValueError(f"unsupported expected_host {expected_host!r}")
    if isinstance(cert_pem, str):
        cert_pem = cert_pem.encode("ascii")
    m = message(pulse, expected_host)
    cert = x509.load_pem_x509_certificate(cert_pem)
    nist = expected_host == "beacon.nist.gov"
    cert_id = cert.fingerprint(hashes.SHA512()).hex() if nist else hashlib.sha512(cert_pem).hexdigest()
    key = cert.public_key()
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("unsupported key")
    sig = raw(pulse["signatureValue"], (key.key_size + 7) // 8)
    when = datetime.fromisoformat(pulse["timeStamp"].replace("Z", "+00:00"))
    try:
        key.verify(sig, m, padding.PKCS1v15(), hashes.SHA512())
        signed = True
    except InvalidSignature:
        signed = False
    out_ok = hashlib.sha512(m + sig).digest() == raw(pulse["outputValue"], 64)
    id_ok = cert_id == pulse["certificateId"].lower()
    time_ok = cert.not_valid_before_utc <= when <= cert.not_valid_after_utc
    trusted_set = {str(cid).strip().lower() for cid in (trusted_cert_ids or ()) if cid}
    trusted_ok = bool(trusted_set) and (cert_id in trusted_set)
    return {
        "signature_math_valid": signed,
        "output_hash_valid": out_ok,
        ("certificate_der_hash_valid" if nist else "certificate_pem_hash_valid"): id_ok,
        "certificate_time_valid": time_ok,
        "certificate_explicitly_trusted": trusted_ok,
        "certificate_sha512": cert_id,
        "verified": bool(
            signed
            and out_ok
            and id_ok
            and time_ok
            and (trusted_ok if require_trusted_cert else True)
        ),
    }


def verify_beacon20_pair(pulse, prev, expected_host) -> dict:
    """Chain checks between a pulse and its predecessor (audit/auth.py:verify_pair)."""
    _require_crypto()
    if expected_host not in ("quantum-entropy.sg", "beacon.nist.gov"):
        raise ValueError(f"unsupported expected_host {expected_host!r}")
    message(pulse, expected_host)
    message(prev, expected_host)
    t = lambda x: datetime.fromisoformat(x["timeStamp"].replace("Z", "+00:00"))
    previous = next(r for r in pulse["listValues"] if r["type"] == "previous")
    return {
        "adjacent": pulse["chainIndex"] == prev["chainIndex"]
        and pulse["pulseIndex"] == prev["pulseIndex"] + 1
        and (t(pulse) - t(prev)).total_seconds() == 60,
        "previous_link_valid": previous.get("uri") == prev["uri"]
        and raw(previous["value"], 64) == raw(prev["outputValue"], 64),
        "precommitment_valid": hashlib.sha512(
            raw(pulse["localRandomValue"], 64)).digest()
        == raw(prev["precommitmentValue"], 64),
    }


DRAND_QUICKNET_PUBKEY_HEX = (
    "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c"
    "8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb"
    "5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a"
)
DRAND_QUICKNET_DST = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"


def drand_time_for_round(rnd: int) -> str:
    """Deterministic drand timestamp: 1692803367 + (round - 1) * 3, ISO UTC."""
    if type(rnd) is not int or rnd < 1:
        raise ValueError("drand round must be a positive integer")
    epoch = DRAND_GENESIS + (rnd - 1) * DRAND_PERIOD
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def verify_drand_pulse(
    pulse,
    expected_round=None,
    *,
    pubkey_hex: str = DRAND_QUICKNET_PUBKEY_HEX,
    verify_bls: bool = True,
) -> dict:
    """Cryptographically verify a drand quicknet pulse (BLS12-381 G1/G2 + SHA-256 randomness)."""
    if not isinstance(pulse, dict):
        raise ValueError("drand pulse must be a dict")
    missing = [k for k in ("round", "randomness", "signature") if k not in pulse]
    if missing:
        raise ValueError(f"drand pulse missing fields: {missing}")
    rnd = pulse["round"]
    if type(rnd) is not int or rnd < 1:
        raise ValueError("bad drand round")
    randomness = raw(pulse["randomness"], 32)  # 64 hex chars = 32 bytes
    signature = raw(pulse["signature"], 48)    # quicknet BLS12-381 G1 signature = 48 bytes
    rand_matches_sig = hashlib.sha256(signature).digest() == randomness

    bls_ok = False
    if verify_bls:
        try:
            from py_ecc.optimized_bls12_381 import G2, pairing, is_inf, multiply, curve_order
            from py_ecc.bls.hash_to_curve import hash_to_G1
            from py_ecc.bls.g2_primitives import pubkey_to_G1, signature_to_G2

            msg = hashlib.sha256(rnd.to_bytes(8, "big")).digest()
            H = hash_to_G1(msg, DRAND_QUICKNET_DST, hashlib.sha256)
            pk_g2 = signature_to_G2(raw(pubkey_hex, 96))
            sig_g1 = pubkey_to_G1(signature)
            bls_ok = (not is_inf(sig_g1) and not is_inf(pk_g2)
                      and is_inf(multiply(sig_g1, curve_order)) and is_inf(multiply(pk_g2, curve_order))
                      and pairing(G2, sig_g1) == pairing(pk_g2, H))
        except Exception:
            bls_ok = False

    ts = pulse.get("time") or ""
    ts_ok = True
    if ts:
        s = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
        try:
            dt = datetime.fromisoformat(s)
            epoch = int(dt.timestamp())
            ts_ok = (epoch == DRAND_GENESIS + (rnd - 1) * DRAND_PERIOD)
        except ValueError:
            ts_ok = False

    expected_round_ok = True if expected_round is None else (rnd == expected_round)
    return {
        "round": rnd,
        "expected_round_ok": expected_round_ok,
        "randomness_hex": randomness.hex(),
        "signature_hex": signature.hex(),
        "randomness_matches_signature": rand_matches_sig,
        "bls_signature_valid": bls_ok,
        "timestamp_ok": ts_ok,
        "expected_time": drand_time_for_round(rnd),
        "verified": bool(expected_round_ok and ts_ok and rand_matches_sig and bls_ok),
    }


def derive_key_id(alg: int, key_bytes: bytes) -> int:
    """Deterministic 16-bit non-zero key_id bound to (alg, 32-byte key)."""
    if len(key_bytes) != 32:
        raise ValueError("key_bytes must be 32 bytes")
    val = int.from_bytes(
        hashlib.sha256(b"ASI6-KEYID:" + bytes([alg]) + key_bytes).digest()[:2],
        "big",
    )
    return val if val != 0 else 1


def verify_ed25519_pop(pubkey_bytes: bytes, commit_digest_hex: str, signature_bytes: bytes) -> bool:
    """Verify Ed25519 proof-of-possession signature over ASI6-POP || pubkey || commit_digest."""
    _require_crypto()
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if len(pubkey_bytes) != 32 or len(signature_bytes) != 64:
        return False
    msg = b"ASI6-POP:" + pubkey_bytes + raw(commit_digest_hex, 32)
    try:
        Ed25519PublicKey.from_public_bytes(pubkey_bytes).verify(signature_bytes, msg)
        return True
    except InvalidSignature:
        return False