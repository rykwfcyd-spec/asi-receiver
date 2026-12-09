"""RFC 3161 TSA client, full CMS SignedData cryptographic verifier, and non-circular Merkle ledger.

Verifies:
1. RFC 3161 TimeStampReq / TimeStampResp DER structure (SHA-256 OID 2.16.840.1.101.3.4.2.1).
2. Full CMS SignedData cryptographic signature (RFC 5652 §5.4 signedAttrs SET re-encoding),
   messageDigest == H(TSTInfo), ExtendedKeyUsage.TIME_STAMPING, certificate validity at genTime,
   and X.509 certificate chain verification against pinned trusted TSA CA certificates.
3. RFC 3161 §2.4.2 pre-issuance bound: genTime + accuracy < target_time.
4. Non-circular domain-separated SHA-256 Merkle root strictly over
   archive/**, signals/**, and state/EVALUES.json (never state/ACK.json or ledger/**).
"""
from __future__ import annotations

import hashlib
import secrets
import ssl
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

# ------------------------------------------------------------------ DER OIDs

_OID_SHA1 = bytes.fromhex("2b0e03021a")              # 1.3.14.3.2.26
_OID_SHA256 = bytes.fromhex("608648016503040201")    # 2.16.840.1.101.3.4.2.1
_OID_SHA384 = bytes.fromhex("608648016503040202")    # 2.16.840.1.101.3.4.2.2
_OID_SHA512 = bytes.fromhex("608648016503040203")    # 2.16.840.1.101.3.4.2.3
_OID_SIGNED_DATA = bytes.fromhex("2a864886f70d010702")          # 1.2.840.113549.1.7.2
_OID_DATA = bytes.fromhex("2a864886f70d010701")                 # 1.2.840.113549.1.7.1
_OID_TST_INFO = bytes.fromhex("2a864886f70d0109100104")         # 1.2.840.113549.1.9.16.1.4
_OID_MESSAGE_DIGEST = bytes.fromhex("2a864886f70d010904")       # 1.2.840.113549.1.9.4
_OID_CONTENT_TYPE = bytes.fromhex("2a864886f70d010903")         # 1.2.840.113549.1.9.3
_OID_SIGNING_CERTIFICATE = bytes.fromhex("2a864886f70d010910020c")     # 1.2.840.113549.1.9.16.2.12
_OID_SIGNING_CERTIFICATE_V2 = bytes.fromhex("2a864886f70d010910022f")  # 1.2.840.113549.1.9.16.2.47

_HASH_OIDS = {
    _OID_SHA256: (hashlib.sha256, hashes.SHA256()),
    _OID_SHA384: (hashlib.sha384, hashes.SHA384()),
    _OID_SHA512: (hashlib.sha512, hashes.SHA512()),
}

_SIG_ALG_OIDS = {
    bytes.fromhex("2a864886f70d01010b"): ("rsa", _OID_SHA256),   # sha256WithRSAEncryption
    bytes.fromhex("2a864886f70d01010c"): ("rsa", _OID_SHA384),   # sha384WithRSAEncryption
    bytes.fromhex("2a864886f70d01010d"): ("rsa", _OID_SHA512),   # sha512WithRSAEncryption
    bytes.fromhex("2a864886f70d010101"): ("rsa", None),          # rsaEncryption
    bytes.fromhex("2a8648ce3d040302"): ("ec", _OID_SHA256),      # ecdsa-with-SHA256
    bytes.fromhex("2a8648ce3d040303"): ("ec", _OID_SHA384),      # ecdsa-with-SHA384
    bytes.fromhex("2a8648ce3d040304"): ("ec", _OID_SHA512),      # ecdsa-with-SHA512
}

OID_NAMES = {
    _OID_SHA1.hex(): "1.3.14.3.2.26",
    _OID_SHA256.hex(): "2.16.840.1.101.3.4.2.1",
    _OID_SHA384.hex(): "2.16.840.1.101.3.4.2.2",
    _OID_SHA512.hex(): "2.16.840.1.101.3.4.2.3",
    _OID_SIGNED_DATA.hex(): "1.2.840.113549.1.7.2",
    _OID_DATA.hex(): "1.2.840.113549.1.7.1",
    _OID_TST_INFO.hex(): "1.2.840.113549.1.9.16.1.4",
}

TSA_ALLOWED_HOSTS = frozenset({
    "freetsa.org",
    "timestamp.digicert.com",
    "timestamp.sectigo.com",
})

DEFAULT_TSA_URLS = (
    "https://freetsa.org/tsr",
    "https://timestamp.digicert.com",
)


# ------------------------------------------------------------------ DER basics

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


def _der_null() -> bytes:
    return b"\x05\x00"


def _der_octets(data: bytes) -> bytes:
    return _tlv(0x04, data)


def _der_seq(*parts: bytes) -> bytes:
    return _tlv(0x30, b"".join(parts))


def _der_set(*parts: bytes) -> bytes:
    return _tlv(0x31, b"".join(parts))


class _Elem:
    __slots__ = ("tag", "content", "start", "end", "raw")

    def __init__(self, tag: int, content: bytes, start: int, end: int, raw: bytes):
        self.tag = tag
        self.content = content
        self.start = start
        self.end = end
        self.raw = raw


def _parse_elem(data: bytes, off: int = 0) -> _Elem:
    if off >= len(data):
        raise ValueError("DER: unexpected end of input")
    tag = data[off]
    p = off + 1
    if p >= len(data):
        raise ValueError("DER: truncated length")
    first = data[p]
    p += 1
    if first < 0x80:
        length = first
    else:
        nbytes = first & 0x7F
        if nbytes == 0 or p + nbytes > len(data):
            raise ValueError("DER: unsupported indefinite or truncated length")
        length = int.from_bytes(data[p:p + nbytes], "big")
        p += nbytes
    end = p + length
    if end > len(data):
        raise ValueError("DER: content overruns buffer")
    return _Elem(tag, data[p:end], off, end, data[off:end])


def _children(elem: _Elem) -> list[_Elem]:
    out = []
    off = 0
    content = elem.content
    while off < len(content):
        ch = _parse_elem(content, off)
        out.append(ch)
        off = ch.end
    return out


def _safe_children(elem: _Elem) -> list[_Elem]:
    try:
        return _children(elem)
    except ValueError:
        return []


# ------------------------------------------------------------ TimeStampReq

def build_tsq(digest_sha256: bytes, nonce: int | None = None) -> bytes:
    """RFC 3161 TimeStampReq DER: version v1, SHA-256 messageImprint,
    optional nonce, certReq=TRUE."""
    if not isinstance(digest_sha256, (bytes, bytearray)) or len(digest_sha256) != 32:
        raise ValueError("digest_sha256 must be 32 bytes")
    msg_imprint = _der_seq(
        _der_seq(_der_oid(_OID_SHA256), _der_null()),
        _der_octets(bytes(digest_sha256)),
    )
    parts = [_der_int(1), msg_imprint]
    if nonce is not None:
        if not isinstance(nonce, int) or nonce < 0:
            raise ValueError("nonce must be a non-negative integer")
        parts.append(_der_int(nonce))
    parts.append(_der_bool(True))  # certReq = TRUE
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
        frac = (frac + "000000")[:6]
    else:
        frac = "000000"
    if len(s) == 12:
        s += "00"
    dt = datetime.strptime(s, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    return dt.replace(microsecond=int(frac))


def _extract_signed_data_and_tst(tsr_der: bytes) -> tuple[int, _Elem | None, bytes | None, _Elem | None]:
    """Return (pki_status, signed_data_elem, tstinfo_raw_bytes, tstinfo_elem)."""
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
    if len(kids) < 2:
        return status, None, None, None

    token = kids[1]  # ContentInfo SEQUENCE
    tk = _children(token)
    if len(tk) < 2 or tk[0].tag != 0x06 or tk[0].content != _OID_SIGNED_DATA:
        return status, None, None, None
    if tk[1].tag != 0xA0:
        return status, None, None, None
    sd_kids = _children(tk[1])
    if not sd_kids or sd_kids[0].tag != 0x30:
        return status, None, None, None
    signed_data = sd_kids[0]

    # SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo, [0] certs, [1] crls, signerInfos }
    sd_fields = _children(signed_data)
    if len(sd_fields) < 4:
        return status, signed_data, None, None
    encap = sd_fields[2]
    encap_kids = _children(encap)
    if len(encap_kids) != 2 or encap_kids[0].tag != 0x06 or encap_kids[0].content != _OID_TST_INFO or encap_kids[1].tag != 0xA0:
        return status, signed_data, None, None
    ec_inner = _children(encap_kids[1])
    if not ec_inner or ec_inner[0].tag != 0x04:
        return status, signed_data, None, None
    tst_bytes = ec_inner[0].content
    tst_elem = _parse_elem(tst_bytes)
    return status, signed_data, tst_bytes, tst_elem


def parse_tsr(tsr_der: bytes) -> dict:
    """Parse a TimeStampResp DER into status, messageImprint, genTime, and accuracy."""
    status, _sd, _tst_bytes, tst = _extract_signed_data_and_tst(tsr_der)
    result = {
        "status": status,
        "status_ok": status in (0, 1),
        "token_present": _sd is not None,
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
        "accuracy": {"seconds": 0, "millis": 0, "micros": 0},
        "nonce": None,
    }
    if tst is None or tst.tag != 0x30:
        return result
    tkids = _children(tst)
    if len(tkids) < 5 or tkids[0].tag != 0x02 or tkids[1].tag != 0x06 or tkids[4].tag != 0x18:
        return result

    result["tstinfo_present"] = True
    try:
        msg_imprint = tkids[2]
        mi = _children(msg_imprint)
        if len(mi) < 2 or mi[0].tag != 0x30 or mi[1].tag != 0x04:
            raise ValueError("invalid messageImprint")
        alg = _children(mi[0])
        if alg and alg[0].tag == 0x06:
            oid_hex = alg[0].content.hex()
            result["message_imprint_oid"] = OID_NAMES.get(oid_hex, oid_hex)
        result["message_imprint_hash_hex"] = mi[1].content.hex()
        if tkids[3].tag != 0x02:
            raise ValueError("invalid serialNumber")
        result["serial_number"] = int.from_bytes(tkids[3].content, "big")
        result["gen_time"] = _parse_gentime(tkids[4].content.decode("ascii"))
    except (ValueError, IndexError, UnicodeDecodeError) as exc:
        raise ValueError(f"malformed TSTInfo: {exc}") from exc
    for kid in tkids[5:]:
        if kid.tag == 0x30 and not result["accuracy_present"]:  # RFC 3161 §2.4.2 Accuracy SEQUENCE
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
        elif kid.tag == 0x02 and result["nonce"] is None:
            result["nonce"] = int.from_bytes(kid.content, "big")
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


# ------------------------------------------------ Full CMS Cryptographic Verify

def load_trusted_tsa_cas(repo_root: Path) -> list[bytes]:
    """Load all pinned PEM CA certificates from trust/tsa_ca/."""
    ca_dir = Path(repo_root) / "trust" / "tsa_ca"
    pems: list[bytes] = []
    if ca_dir.is_dir():
        for p in sorted(ca_dir.glob("*.pem")):
            pems.append(p.read_bytes())
    return pems


def load_extra_tsa_certs(repo_root: Path) -> list[bytes]:
    """Load optional pinned leaf/intermediate TSA certs (.crt) from trust/tsa_ca/."""
    ca_dir = Path(repo_root) / "trust" / "tsa_ca"
    certs: list[bytes] = []
    if ca_dir.is_dir():
        for p in sorted(ca_dir.glob("*.crt")):
            certs.append(p.read_bytes())
    return certs


def _verify_cert_chain(leaf: x509.Certificate, intermediates: list[x509.Certificate],
                       roots: list[x509.Certificate], at_time: datetime) -> bool:
    """Verify leaf chains cryptographically to at least one trusted root CA."""
    if not roots:
        return False
    visited: set[bytes] = set()
    cur = leaf
    depth = 0
    def ca_ok(cert, below):
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            if not bc.ca or (bc.path_length is not None and below > bc.path_length):
                return False
            try:
                if not cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign:
                    return False
            except x509.ExtensionNotFound:
                pass
            return True
        except x509.ExtensionNotFound:
            return False
    for _ in range(6):
        if not (cur.not_valid_before_utc <= at_time <= cur.not_valid_after_utc):
            return False
        fp = cur.fingerprint(hashes.SHA256())
        if fp in visited:
            return False
        visited.add(fp)
        for root in roots:
            if cur.fingerprint(hashes.SHA256()) == root.fingerprint(hashes.SHA256()):
                return depth > 0 and ca_ok(root, depth-1)
            if cur.issuer == root.subject and ca_ok(root, depth):
                try:
                    cur.verify_directly_issued_by(root)
                    if root.not_valid_before_utc <= at_time <= root.not_valid_after_utc:
                        return True
                except Exception:
                    pass
        # Step up via intermediate
        next_cert = None
        for cand in intermediates:
            if cand.subject == cur.issuer and cand.fingerprint(hashes.SHA256()) not in visited and ca_ok(cand, depth):
                try:
                    cur.verify_directly_issued_by(cand)
                    next_cert = cand
                    break
                except Exception:
                    continue
        if next_cert is None:
            return False
        cur = next_cert
        depth += 1
    return False


def _verify_signing_cert_attr(attr_oid: bytes, vals: list[_Elem], signer_cert_der: bytes) -> bool:
    """Verify RFC 2634 SigningCertificate or RFC 5035 SigningCertificateV2 against signer DER."""
    if len(vals) != 1 or vals[0].tag != 0x30:
        return False
    sc_fields = _children(vals[0])
    if not sc_fields or sc_fields[0].tag != 0x30:
        return False
    certs_seq = _children(sc_fields[0])
    if not certs_seq or certs_seq[0].tag != 0x30:
        return False
    ess = _children(certs_seq[0])
    if not ess:
        return False
    if attr_oid == _OID_SIGNING_CERTIFICATE:
        if ess[0].tag != 0x04:
            return False
        return ess[0].content == hashlib.sha1(signer_cert_der).digest()
    if attr_oid == _OID_SIGNING_CERTIFICATE_V2:
        if ess[0].tag == 0x30:
            if len(ess) < 2 or ess[1].tag != 0x04:
                return False
            alg_kids = _children(ess[0])
            if not alg_kids or alg_kids[0].tag != 0x06 or alg_kids[0].content not in _HASH_OIDS:
                return False
            hash_fn = _HASH_OIDS[alg_kids[0].content][0]
            cert_hash = ess[1].content
        elif ess[0].tag == 0x04:
            hash_fn = hashlib.sha256
            cert_hash = ess[0].content
        else:
            return False
        return cert_hash == hash_fn(signer_cert_der).digest()
    return False


def verify_tsr_crypto(tsr_der: bytes, trusted_ca_pems: list[bytes],
                      extra_certs_pem: list[bytes] | None = None) -> dict:
    """Cryptographically verify a RFC 3161 TimeStampResp CMS SignedData token.

    Checks:
    - CMS SignedData signature over RFC 5652 §5.4 DER SET(signedAttrs)
    - Explicit signatureAlgorithm OID & digestAlgorithm consistency (no SHA-1)
    - messageDigest signed attribute == H(TSTInfo)
    - signingCertificate / signingCertificateV2 signed attribute matches signer cert
    - Signer certificate ExtendedKeyUsage includes id-kp-timeStamping
    - Signer certificate validity covers TSTInfo.genTime
    - Signer certificate chains cryptographically to trusted_ca_pems
    """
    out = {
        "crypto_verified": False,
        "signature_valid": False,
        "message_digest_valid": False,
        "signing_cert_valid": False,
        "eku_time_stamping": False,
        "cert_time_valid": False,
        "chain_verified": False,
        "signer_subject": None,
        "reason": None,
    }
    try:
        if not isinstance(tsr_der, (bytes, bytearray)):
            raise ValueError("tsr_der must be bytes")
        status, sd, tst_bytes, _tst_elem = _extract_signed_data_and_tst(tsr_der)
        info = parse_tsr(tsr_der)

        if status not in (0, 1) or sd is None or tst_bytes is None or not info["tstinfo_present"]:
            out["reason"] = "missing_signed_data_or_tstinfo"
            return out

        sd_fields = _children(sd)
        embedded_certs: list[x509.Certificate] = []
        signer_infos_elem: _Elem | None = None
        for f in sd_fields[3:]:
            if f.tag == 0xA0:  # [0] IMPLICIT CertificateSet
                for c_elem in _children(f):
                    if c_elem.tag == 0x30:
                        embedded_certs.append(x509.load_der_x509_certificate(c_elem.raw))
            elif f.tag == 0x31:  # SignerInfos SET
                signer_infos_elem = f

        if extra_certs_pem:
            for pem in extra_certs_pem:
                embedded_certs.append(x509.load_pem_x509_certificate(pem))

        if signer_infos_elem is None:
            out["reason"] = "missing_signer_infos"
            return out
        sinfos = _children(signer_infos_elem)
        if not sinfos:
            out["reason"] = "empty_signer_infos"
            return out

        # Parse SignerInfo ::= SEQUENCE { version, sid, digestAlgorithm, [0] signedAttrs, signatureAlgorithm, signature }
        si = _children(sinfos[0])
        if len(si) < 5 or len(sinfos) != 1:
            out["reason"] = "malformed_signer_info"
            return out

        sid_elem = si[1]
        dig_alg_kids = _children(si[2])
        if not dig_alg_kids or dig_alg_kids[0].tag != 0x06 or dig_alg_kids[0].content not in _HASH_OIDS:
            out["reason"] = "unsupported_digest_algorithm"
            return out
        dig_oid = dig_alg_kids[0].content
        py_hash_fn, crypto_hash_alg = _HASH_OIDS[dig_oid]

        idx = 3
        signed_attrs_elem: _Elem | None = None
        if idx < len(si) and si[idx].tag == 0xA0:
            signed_attrs_elem = si[idx]
            idx += 1
        if idx + 1 >= len(si):
            out["reason"] = "missing_signature_fields"
            return out
        sig_alg_elem = si[idx]
        if sig_alg_elem.tag != 0x30:
            out["reason"] = "invalid_signature_algorithm"
            return out
        sig_alg_kids = _children(sig_alg_elem)
        if not sig_alg_kids or sig_alg_kids[0].tag != 0x06 or sig_alg_kids[0].content not in _SIG_ALG_OIDS:
            out["reason"] = "unsupported_signature_algorithm"
            return out
        sig_key_type, expected_dig_oid = _SIG_ALG_OIDS[sig_alg_kids[0].content]
        if expected_dig_oid is not None and expected_dig_oid != dig_oid:
            out["reason"] = "signature_digest_algorithm_mismatch"
            return out
        if si[idx + 1].tag != 0x04:
            out["reason"] = "invalid_signature_field"
            return out
        sig_bytes = si[idx + 1].content

        # Locate signer certificate matching sid (IssuerAndSerialNumber SEQUENCE or [0] SKI)
        signer_cert: x509.Certificate | None = None
        if sid_elem.tag == 0x30:
            sid_parts = _children(sid_elem)
            if len(sid_parts) == 2 and sid_parts[1].tag == 0x02:
                target_serial = int.from_bytes(sid_parts[1].content, "big")
                for c in embedded_certs:
                    if c.serial_number == target_serial and c.issuer.public_bytes() == sid_parts[0].raw:
                        signer_cert = c
                        break
        elif sid_elem.tag == 0x80:
            target_ski = sid_elem.content
            for c in embedded_certs:
                try:
                    ski = c.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
                    if ski == target_ski:
                        signer_cert = c
                        break
                except x509.ExtensionNotFound:
                    continue

        if signer_cert is None:
            out["reason"] = "signer_certificate_not_found"
            return out
        out["signer_subject"] = signer_cert.subject.rfc4514_string()

        # Verify EKU includes TIME_STAMPING
        try:
            eku_ext = signer_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
            out["eku_time_stamping"] = eku_ext.critical and list(eku_ext.value) == [ExtendedKeyUsageOID.TIME_STAMPING]
        except x509.ExtensionNotFound:
            out["eku_time_stamping"] = False

        gen_time = info["gen_time"]
        try:
            if signer_cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                out["reason"] = "tsa_signer_is_ca"
                return out
        except x509.ExtensionNotFound:
            pass
        try:
            ku = signer_cert.extensions.get_extension_for_class(x509.KeyUsage).value
            if not (ku.digital_signature or ku.content_commitment):
                out["reason"] = "tsa_signer_key_usage"
                return out
        except x509.ExtensionNotFound:
            pass
        if gen_time is not None:
            out["cert_time_valid"] = (
                signer_cert.not_valid_before_utc <= gen_time <= signer_cert.not_valid_after_utc
            )

        # Verify messageDigest, contentType, and signingCertificate(V2) per RFC 5652 & RFC 5816
        expected_tst_digest = py_hash_fn(tst_bytes).digest()
        if signed_attrs_elem is None:
            out["reason"] = "missing_signed_attributes"
            return out
        attrs = _children(signed_attrs_elem)
        found_md: bytes | None = None
        content_types = []
        digest_attrs = []
        sc_attrs: list[tuple[bytes, list[_Elem]]] = []
        for attr in attrs:
            ak = _children(attr)
            if len(ak) != 2 or ak[0].tag != 0x06 or ak[1].tag != 0x31:
                continue
            vals = _children(ak[1])
            if ak[0].content == _OID_MESSAGE_DIGEST:
                digest_attrs.append(vals)
            elif ak[0].content == _OID_CONTENT_TYPE:
                content_types.append(vals)
            elif ak[0].content in (_OID_SIGNING_CERTIFICATE, _OID_SIGNING_CERTIFICATE_V2):
                sc_attrs.append((ak[0].content, vals))
        if len(digest_attrs) == 1 and len(digest_attrs[0]) == 1 and digest_attrs[0][0].tag == 0x04:
            found_md = digest_attrs[0][0].content
        out["message_digest_valid"] = (
            found_md == expected_tst_digest
            and len(content_types) == 1
            and len(content_types[0]) == 1
            and content_types[0][0].tag == 0x06
            and content_types[0][0].content == _OID_TST_INFO
        )
        signer_cert_der = signer_cert.public_bytes(serialization.Encoding.DER)
        if not sc_attrs:
            out["signing_cert_valid"] = False
            out["reason"] = "missing_signing_certificate_attr"
        else:
            out["signing_cert_valid"] = all(
                _verify_signing_cert_attr(oid, vals, signer_cert_der)
                for oid, vals in sc_attrs
            )
            if not out["signing_cert_valid"]:
                out["reason"] = "signing_certificate_mismatch"

        # RFC 5652 §5.4: replace IMPLICIT [0] tag (0xA0) with EXPLICIT SET tag (0x31)
        data_to_verify = _tlv(0x31, signed_attrs_elem.content)

        # Cryptographic signature verification
        pub = signer_cert.public_key()
        try:
            if sig_key_type == "rsa" and isinstance(pub, rsa.RSAPublicKey):
                pub.verify(sig_bytes, data_to_verify, padding.PKCS1v15(), crypto_hash_alg)
                out["signature_valid"] = True
            elif sig_key_type == "ec" and isinstance(pub, ec.EllipticCurvePublicKey):
                pub.verify(sig_bytes, data_to_verify, ec.ECDSA(crypto_hash_alg))
                out["signature_valid"] = True
            else:
                out["reason"] = "signature_algorithm_key_mismatch"
        except InvalidSignature:
            out["signature_valid"] = False
            out["reason"] = "invalid_cms_signature"

        # Certificate chain verification against pinned trusted TSA CA roots
        roots = [x509.load_pem_x509_certificate(p) for p in trusted_ca_pems]
        intermediates = [c for c in embedded_certs if c != signer_cert]
        if gen_time is not None:
            out["chain_verified"] = _verify_cert_chain(signer_cert, intermediates, roots, gen_time)
    except (ValueError, IndexError, UnicodeDecodeError, TypeError, OverflowError) as exc:
        out["reason"] = f"der_error: {exc}"
        return out

    out["crypto_verified"] = bool(
        out["signature_valid"]
        and out["message_digest_valid"]
        and out["signing_cert_valid"]
        and out["eku_time_stamping"]
        and out["cert_time_valid"]
        and out["chain_verified"]
    )
    if not out["crypto_verified"] and out["reason"] is None:
        out["reason"] = "crypto_policy_check_failed"
    return out


# ------------------------------------------------------- pre-issuance check

def verify_pre_issuance(
    tsr_input: bytes | dict,
    expected_digest_hex: str,
    target_time_iso: str,
    *,
    trusted_ca_pems: list[bytes] | None = None,
    extra_certs_pem: list[bytes] | None = None,
    require_crypto: bool = True,
) -> dict:
    """Verify RFC 3161 pre-issuance proof (RFC 3161 §2.4.2 + CMS signature & chain).

    When ``require_crypto=True`` (default), ``tsr_input`` MUST be raw DER bytes
    and ``trusted_ca_pems`` MUST verify the CMS signature and CA chain.
    """
    if not isinstance(expected_digest_hex, str):
        raise ValueError("expected_digest_hex must be a hex string")
    exp = expected_digest_hex.lower().strip()
    if not all(c in "0123456789abcdef" for c in exp) or len(exp) != 64:
        raise ValueError("expected_digest_hex is not valid hex")
    t = target_time_iso.strip()
    if t.endswith("Z"):
        t = t[:-1] + "+00:00"
    target = datetime.fromisoformat(t)
    if target.tzinfo is None:
        raise ValueError("target_time_iso must be timezone-aware")
    target = target.astimezone(timezone.utc)

    crypto_res = None
    if isinstance(tsr_input, (bytes, bytearray)):
        tsr_info = parse_tsr(bytes(tsr_input))
        if trusted_ca_pems is not None:
            crypto_res = verify_tsr_crypto(bytes(tsr_input), trusted_ca_pems, extra_certs_pem)
    elif isinstance(tsr_input, dict):
        tsr_info = tsr_input
    else:
        raise ValueError("tsr_input must be DER bytes or parsed dict")

    digest_ok = ((tsr_info.get("message_imprint_hash_hex") or "").lower() == exp
                 and tsr_info.get("message_imprint_oid") == "2.16.840.1.101.3.4.2.1")
    status = tsr_info.get("status")
    gen_time = tsr_info.get("gen_time")
    acc = float(tsr_info.get("effective_accuracy_sec") or 0.0)
    pre_issuance_ok = False
    if gen_time is not None:
        if gen_time.tzinfo is None:
            gen_time = gen_time.replace(tzinfo=timezone.utc)
        pre_issuance_ok = gen_time + timedelta(seconds=acc) < target

    crypto_ok = bool(crypto_res and crypto_res.get("crypto_verified"))
    verified = (
        status in (0, 1)
        and digest_ok
        and pre_issuance_ok
        and (crypto_ok if require_crypto else True)
    )
    return {
        "status": status,
        "status_ok": status in (0, 1),
        "digest_match": digest_ok,
        "gen_time": gen_time.isoformat() if gen_time else None,
        "effective_accuracy_sec": acc,
        "gen_time_plus_acc": (gen_time + timedelta(seconds=acc)).isoformat() if gen_time else None,
        "target_time": target.isoformat(),
        "pre_issuance_ok": pre_issuance_ok,
        "crypto_verified": crypto_ok,
        "crypto_detail": crypto_res,
        "verified": verified,
    }


# --------------------------------------------------------------- TSA client

def request_tsa(
    digest_sha256: bytes,
    url: str | tuple[str, ...] = DEFAULT_TSA_URLS,
    timeout: int = 20,
    *, trusted_ca_pems=None, extra_certs_pem=None,
) -> bytes:
    """POST a TimeStampReq; when trust roots supplied, fail over on invalid CMS too."""
    urls = (url,) if isinstance(url, str) else tuple(url)
    nonce = secrets.randbits(64)
    tsq = build_tsq(digest_sha256, nonce=nonce)
    ctx = ssl.create_default_context()
    last_err: Exception | None = None
    for endpoint in urls:
        parsed = urlparse(endpoint)
        if parsed.scheme != "https" or parsed.hostname not in TSA_ALLOWED_HOSTS:
            raise ValueError(f"TSA URL not allowlisted: {endpoint!r}")
        req = urllib.request.Request(
            endpoint,
            data=tsq,
            headers={
                "Content-Type": "application/timestamp-query",
                "User-Agent": "asi-receiver/6.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                data = resp.read(262_144)
            info = parse_tsr(data)
            if (info["status_ok"] and info["tstinfo_present"]
                    and info["message_imprint_hash_hex"] == digest_sha256.hex()
                    and info["message_imprint_oid"] == "2.16.840.1.101.3.4.2.1"
                    and info.get("nonce") == nonce
                    and (trusted_ca_pems is None or verify_tsr_crypto(data, trusted_ca_pems, extra_certs_pem).get("crypto_verified"))):
                return data
            last_err = RuntimeError(
                f"TSA {endpoint} rejected (status={info['status']}, nonce_ok={info.get('nonce') == nonce})"
            )
        except Exception as exc:
            last_err = exc
            continue
    raise last_err or RuntimeError("all TSA endpoints failed")


# -------------------------------------------------- Non-circular Merkle root

LEAF_PREFIX = b"ASI6-LEAF:"
NODE_PREFIX = b"ASI6-NODE:"
EMPTY_PREFIX = b"ASI6-EMPTY"

MERKLE_INPUT_DIRS = ("archive", "signals")
MERKLE_INPUT_FILES = ("state/EVALUES.json", "state/SCHEDULE.json")
MERKLE_EXCLUDED_DIRS = ("ledger",)
MERKLE_EXCLUDED_FILES = ("state/ACK.json",)


def _leaf_hash(rel_path: str, content: bytes) -> bytes:
    return hashlib.sha256(
        LEAF_PREFIX + rel_path.encode("utf-8") + b"\x00" + hashlib.sha256(content).digest()
    ).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def collect_merkle_inputs(repo_root: Path) -> list[tuple[str, bytes]]:
    root = Path(repo_root)
    items: list[tuple[str, bytes]] = []
    for dname in MERKLE_INPUT_DIRS:
        d = root / dname
        if d.is_dir():
            for p in sorted(d.rglob("*")):
                if p.is_file():
                    rel = p.relative_to(root).as_posix()
                    items.append((rel, p.read_bytes()))
    for fname in MERKLE_INPUT_FILES:
        p = root / fname
        if p.is_file():
            items.append((fname, p.read_bytes()))
    items.sort(key=lambda kv: kv[0])
    return items


def root_from_manifest(manifest: list[dict]) -> str:
    paths = [entry["path"] for entry in manifest]
    if paths != sorted(set(paths)):
        raise ValueError("invalid manifest paths")
    level = []
    for entry in manifest:
        rel = entry["path"]
        if rel.startswith("/") or ".." in rel.split("/") or not (
                rel.startswith(("archive/", "signals/")) or rel in MERKLE_INPUT_FILES):
            raise ValueError("invalid manifest leaf")
        digest = bytes.fromhex(entry["sha256"])
        if len(digest) != 32:
            raise ValueError("invalid leaf digest")
        level.append(hashlib.sha256(LEAF_PREFIX + rel.encode("utf-8") + b"\x00" + digest).digest())
    if not level:
        return hashlib.sha256(EMPTY_PREFIX).hexdigest()
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_node_hash(level[i],level[i+1]) for i in range(0,len(level),2)]
    return level[0].hex()

def compute_data_merkle_root(repo_root: Path) -> dict:
    items = collect_merkle_inputs(repo_root)
    manifest = [{"path":rel,"sha256":hashlib.sha256(content).hexdigest()} for rel,content in items]
    return {"data_merkle_root":root_from_manifest(manifest),"leaf_count":len(items),
            "leaves":[rel for rel,_ in items],"leaf_manifest":manifest}
