"""ASI Receiver v6 — ingestion layer (stdlib-only network I/O).

HTTPS fetchers for the three Beacon 2.0 / drand sources with a strict
host allowlist, redirect-host revalidation, and a 2 MB response cap.

Stdlib only: ``urllib.request``, ``html.parser``, ``json`` — no
third-party HTTP or HTML dependencies.

Error taxonomy (consumed by ``engine.py``):

* :class:`TransientFetchError` — network/5xx/timeout: the engine keeps
  the slot ``PENDING`` and retries (never writes ``EXPIRED_MISSING``
  before the hard deadline because of one of these).
* :class:`PermanentFetchError` — 4xx / malformed payload / unreachable
  anchor: after the hard deadline the engine finalises the slot as
  ``EXPIRED_MISSING``.
* :class:`IngestError` — policy violation (host not allowlisted,
  response too large, bad redirect).
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from datetime import date, datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlparse

from . import crypto

# ------------------------------------------------------------------ policy

ALLOWED_HOSTS = frozenset({
    "quantum-entropy.sg",
    "beacon.nist.gov",
    "api.drand.sh",
    "api2.drand.sh",
    "api3.drand.sh",
})

MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MB hard cap
DEFAULT_TIMEOUT = 20

NQSN_BASE = "https://quantum-entropy.sg"
NQSN_PULSE_LAST = NQSN_BASE + "/beacon/2.0/pulse/last"
NQSN_CERT_BASE = NQSN_BASE + "/beacon/2.0/certificate"
NQSN_HOST = "quantum-entropy.sg"

NIST_BASE = "https://beacon.nist.gov"
NIST_HOST = "beacon.nist.gov"

DRAND_CHAIN_HASH = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
DRAND_HOSTS = ("api.drand.sh", "api2.drand.sh", "api3.drand.sh")


class IngestError(Exception):
    """Base class for ingestion failures."""


class TransientFetchError(IngestError):
    """Network-level failure; safe to retry before the hard deadline."""


class PermanentFetchError(IngestError):
    """Server-side 4xx / malformed / unreachable; do not retry blindly."""


# ------------------------------------------------------------------ fetch core


class _HostCheckedRedirect(urllib.request.HTTPRedirectHandler):
    """Re-validate scheme and host on every redirect hop."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlparse(newurl)
        if parsed.scheme != "https":
            raise IngestError(f"redirect to non-HTTPS URL: {newurl}")
        if parsed.hostname not in ALLOWED_HOSTS:
            raise IngestError(
                f"redirect to non-allowlisted host {parsed.hostname!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_opener = urllib.request.build_opener(_HostCheckedRedirect)


def _get(url: str, timeout: int = DEFAULT_TIMEOUT) -> bytes:
    """GET ``url`` under the allowlist/cap policy; returns raw bytes."""
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise IngestError(f"only HTTPS is allowed, got {url!r}")
    if parsed.hostname not in ALLOWED_HOSTS:
        raise IngestError(f"host {parsed.hostname!r} not in allowlist")
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "asi-receiver/6.0",
            "Accept": "application/json, text/plain, */*",
        },
    )
    try:
        with _opener.open(req, timeout=timeout) as resp:
            data = resp.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        if exc.code in (408, 425, 429, 500, 502, 503, 504) or exc.code >= 500:
            raise TransientFetchError(f"HTTP {exc.code} for {url}") from exc
        raise PermanentFetchError(f"HTTP {exc.code} for {url}") from exc
    except urllib.error.URLError as exc:
        raise TransientFetchError(f"network error for {url}: {exc.reason}") from exc
    except (TimeoutError, OSError) as exc:
        raise TransientFetchError(f"transport error for {url}: {exc}") from exc
    if len(data) > MAX_RESPONSE_BYTES:
        raise IngestError(f"response from {url} exceeds 2 MB cap")
    return data


def get_json(url: str, timeout: int = DEFAULT_TIMEOUT):
    data = _get(url, timeout=timeout)
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PermanentFetchError(f"malformed JSON from {url}") from exc


def get_json_from(path: str) -> dict:
    """Fetch ``{NQSN_BASE}{path}`` as JSON (path must start with '/')."""
    if not path.startswith("/"):
        raise IngestError(f"beacon path must start with '/': {path!r}")
    return get_json(urljoin(NQSN_BASE, path))


def _iso_to_ms(iso: str) -> int:
    dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise PermanentFetchError(f"timestamp {iso!r} is not timezone-aware")
    return int(dt.timestamp() * 1000)


def _pulse_time_ms(pulse: dict) -> int:
    return _iso_to_ms(pulse["timeStamp"])


# ------------------------------------------------------------------ NQSN


_CERT_ID_RE = re.compile(r"[0-9a-fA-F]{128}")


def _validate_cert_id(certificate_id: str) -> str:
    if not isinstance(certificate_id, str) or not _CERT_ID_RE.fullmatch(certificate_id):
        raise PermanentFetchError(f"invalid certificateId {certificate_id!r}")
    return certificate_id.lower()


def _load_local_nist_cert(cert_id: str) -> str | None:
    """Optional local PEM fallback under trust/nist/<cert_id>.pem verified by SHA-512."""
    cid = _validate_cert_id(cert_id)
    local_path = Path(__file__).resolve().parents[2] / "trust" / "nist" / f"{cid}.pem"
    if not local_path.is_file():
        return None
    pem = local_path.read_text(encoding="utf-8")
    try:
        actual = crypto.nist_certificate_id(pem.encode("ascii"))
    except ValueError:
        return None
    if actual != cid:
        return None
    return pem


def fetch_nqsn_certificate(certificate_id: str) -> str:
    """Fetch the beacon certificate PEM for ``certificate_id``."""
    cid = _validate_cert_id(certificate_id)
    return _get(f"{NQSN_CERT_BASE}/{cid}").decode("utf-8")


def _unwrap_pulse(obj):
    if isinstance(obj, dict) and isinstance(obj.get("pulse"), dict):
        return obj["pulse"]
    return obj


def _find_ref(pulse: dict, name: str):
    for ref in pulse.get("listValues", []):
        if isinstance(ref, dict) and (ref.get("type") == name or ref.get("name") == name):
            return ref
    return None


def _reference_url(ref: dict, expected_host: str) -> str:
    uri = ref.get("uri", "")
    parsed = urlparse(uri)
    if parsed.scheme != "https" or parsed.hostname != expected_host:
        raise IngestError(f"reference host {parsed.hostname!r} does not match {expected_host!r}")
    return uri


def fetch_nqsn_time(target_iso: str, max_day_hops: int = 10, *, trusted_cert_ids=None) -> dict:
    """Fetch and cryptographically verify the NQSN pulse at exact UTC minute ``target_iso``."""
    target_ms = _iso_to_ms(target_iso)
    target_dt = datetime.fromtimestamp(target_ms / 1000.0, tz=timezone.utc)
    if target_dt.second != 0 or target_dt.microsecond != 0:
        raise PermanentFetchError(f"NQSN target timestamp must be minute-aligned: {target_iso!r}")

    pulse = _unwrap_pulse(get_json(NQSN_PULSE_LAST))
    if not isinstance(pulse, dict) or "pulseIndex" not in pulse:
        raise PermanentFetchError("pulse/last did not return a pulse object")

    hops = 0
    while _pulse_time_ms(pulse) != target_ms:
        cur_ms = _pulse_time_ms(pulse)
        delta_min = (cur_ms - target_ms) // 60000
        if delta_min != 0:
            idx = int(pulse["pulseIndex"]) - delta_min
            if idx >= 1:
                try:
                    cand = _unwrap_pulse(get_json_from(
                        f"/beacon/2.0/chain/{pulse['chainIndex']}/pulse/{idx}"))
                    if isinstance(cand, dict) and "timeStamp" in cand and _pulse_time_ms(cand) == target_ms:
                        pulse = cand
                        break
                except IngestError:
                    pass
        day_ref = _find_ref(pulse, "day")
        if day_ref is None or hops >= max_day_hops:
            raise TransientFetchError(
                f"NQSN pulse at exact time {target_iso} not reachable within {max_day_hops} hops"
            )
        pulse = _unwrap_pulse(get_json(_reference_url(day_ref, NQSN_HOST)))
        hops += 1

    if _pulse_time_ms(pulse) != target_ms:
        raise PermanentFetchError(
            f"NQSN timestamp mismatch: got {pulse.get('timeStamp')!r}, expected {target_iso!r}"
        )

    prev_ref = _find_ref(pulse, "previous")
    if prev_ref is None:
        raise PermanentFetchError("pulse has no Previous reference")
    previous = _unwrap_pulse(get_json(_reference_url(prev_ref, NQSN_HOST)))
    if trusted_cert_ids is None:
        trusted_cert_ids = crypto.load_trusted_cert_ids().get("nqsn", frozenset())
    try:
        cert_pem = fetch_nqsn_certificate(pulse["certificateId"])
        previous_cert_pem = (
            cert_pem
            if previous["certificateId"] == pulse["certificateId"]
            else fetch_nqsn_certificate(previous["certificateId"])
        )
        verif = crypto.verify_beacon20_pulse(
            pulse, cert_pem, NQSN_HOST, trusted_cert_ids=trusted_cert_ids
        )
        previous_verif = crypto.verify_beacon20_pulse(
            previous, previous_cert_pem, NQSN_HOST, trusted_cert_ids=trusted_cert_ids
        )
        pair = crypto.verify_beacon20_pair(pulse, previous, NQSN_HOST)
    except (KeyError, ValueError, TypeError) as exc:
        raise PermanentFetchError(f"NQSN pulse structural/crypto error: {exc}") from exc
    verified = (
        bool(verif.get("verified")) and bool(previous_verif.get("verified"))
        and bool(pair.get("previous_link_valid"))
        and bool(pair.get("precommitment_valid"))
        and bool(pair.get("adjacent"))
    )
    return {
        "source": "nqsn",
        "day_utc": target_dt.date().isoformat(),
        "anchor_timeStamp": pulse["timeStamp"],
        "day_hops": hops,
        "pulse": pulse,
        "previous": previous,
        "certificate_pem": cert_pem,
        "previous_certificate_pem": previous_cert_pem,
        "previous_verification": previous_verif,
        "verification": verif,
        "pair_check": pair,
        "verified": verified,
    }


def fetch_nqsn_anchor(day_utc: date, max_day_hops: int = 10) -> dict:
    """Fetch and cryptographically verify the NQSN 16:00:00.000Z anchor for UTC day ``day_utc``."""
    if not isinstance(day_utc, date) or isinstance(day_utc, datetime):
        raise IngestError("day_utc must be a datetime.date")
    return fetch_nqsn_time(f"{day_utc.isoformat()}T16:00:00.000Z", max_day_hops=max_day_hops)


# ------------------------------------------------------------------ NIST


def fetch_nist_time(target_iso: str, *, trusted_cert_ids=None) -> dict:
    """Fetch the NIST beacon pulse at ``target_iso`` (ISO-8601, minute precision).

    Also fetches the predecessor pulse and the beacon certificate (with local
    pinned fallback); validates structural fields via ``crypto.message``,
    certificate pinning against ``trust/roots.json``, and RSA signatures.
    """
    ms = _iso_to_ms(target_iso)
    url = f"{NIST_BASE}/beacon/2.0/pulse/time/{ms}"
    pulse = _unwrap_pulse(get_json(url))
    if not isinstance(pulse, dict) or "pulseIndex" not in pulse:
        raise PermanentFetchError("nist pulse/time did not return a pulse object")

    # Strict exact-timestamp enforcement (never accept a stale or nearby pulse)
    try:
        pulse_ms = _pulse_time_ms(pulse)
    except (KeyError, ValueError, TypeError) as exc:
        raise PermanentFetchError(f"NIST pulse invalid timeStamp: {exc}") from exc
    if pulse_ms != ms:
        raise TransientFetchError(
            f"NIST timestamp mismatch: got {pulse.get('timeStamp')!r}, expected {target_iso!r}"
        )

    # Structural validation (version/cipher/period/references/uri/timestamp).
    try:
        crypto.message(pulse, NIST_HOST)
    except (KeyError, ValueError, TypeError) as exc:
        raise PermanentFetchError(f"NIST pulse structural error: {exc}") from exc

    if trusted_cert_ids is None:
        trusted_cert_ids = crypto.load_trusted_cert_ids().get("nist", frozenset())

    previous = None
    prev_fetch_error = None
    prev_ref = _find_ref(pulse, "previous")
    if prev_ref is not None:
        try:
            previous = _unwrap_pulse(get_json(_reference_url(prev_ref, NIST_HOST)))
        except IngestError as exc:
            previous = None
            prev_fetch_error = str(exc)
    else:
        prev_fetch_error = "missing_previous_reference"

    cert_pem = None
    cert_fetch_error = None
    cert_id = pulse.get("certificateId")
    if cert_id:
        try:
            cid = _validate_cert_id(cert_id)
            try:
                cert_pem = _get(f"{NIST_BASE}/beacon/2.0/certificate/{cid}").decode("utf-8")
            except IngestError as exc:
                cert_fetch_error = str(exc)
                cert_pem = _load_local_nist_cert(cid)
        except PermanentFetchError as exc:
            cert_fetch_error = str(exc)
            cert_pem = None
    else:
        cert_fetch_error = "missing_certificate_id"

    verif = {
        "verified": False,
        "certificate_available": False,
        "reason": cert_fetch_error or "certificate_unavailable",
    }
    previous_verif = {
        "verified": False,
        "reason": prev_fetch_error or "previous_pulse_unavailable",
    }
    previous_cert_pem = None
    pair = None
    if cert_pem is not None:
        try:
            verif = crypto.verify_beacon20_pulse(
                pulse, cert_pem, NIST_HOST, trusted_cert_ids=trusted_cert_ids
            )
            if previous is not None:
                prev_cid = _validate_cert_id(previous["certificateId"])
                if prev_cid == _validate_cert_id(pulse["certificateId"]):
                    previous_cert_pem = cert_pem
                else:
                    try:
                        previous_cert_pem = _get(
                            f"{NIST_BASE}/beacon/2.0/certificate/{prev_cid}"
                        ).decode("utf-8")
                    except IngestError as exc:
                        previous_cert_pem = _load_local_nist_cert(prev_cid)
                        if previous_cert_pem is None:
                            previous_verif = {
                                "verified": False,
                                "certificate_available": False,
                                "reason": str(exc),
                            }
                if previous_cert_pem is not None:
                    previous_verif = crypto.verify_beacon20_pulse(
                        previous,
                        previous_cert_pem,
                        NIST_HOST,
                        trusted_cert_ids=trusted_cert_ids,
                    )
                    pair = crypto.verify_beacon20_pair(pulse, previous, NIST_HOST)
        except (KeyError, ValueError, TypeError) as exc:
            raise PermanentFetchError(f"NIST pulse structural/crypto error: {exc}") from exc
    verified = bool(
        verif.get("verified")
        and previous_verif.get("verified")
        and pair
        and all(pair.values())
    )

    return {
        "source": "nist",
        "target_iso": target_iso,
        "pulse": pulse,
        "previous": previous,
        "certificate_pem": cert_pem,
        "previous_certificate_pem": previous_cert_pem,
        "previous_verification": previous_verif,
        "verification": verif,
        "pair_check": pair,
        "verified": verified,
    }


# ------------------------------------------------------------------ drand


def fetch_drand_round(round_num: int | None = None) -> dict:
    """Fetch a drand quicknet round (``None`` = latest) and validate it.

    Tries the primary ``api.drand.sh`` host first, then ``api2``/``api3``
    on transient failures. Validation is format-only offline (round,
    randomness/signature shape, deterministic time) via
    ``crypto.verify_drand_pulse``.
    """
    if round_num is not None:
        if not isinstance(round_num, int) or round_num < 0:
            raise IngestError(f"invalid drand round {round_num!r}")
        suffix = str(round_num)
    else:
        suffix = "latest"

    last_exc: IngestError | None = None
    for host in DRAND_HOSTS:
        url = f"https://{host}/{DRAND_CHAIN_HASH}/public/{suffix}"
        try:
            pulse = get_json(url)
        except TransientFetchError as exc:
            last_exc = exc
            continue
        if not isinstance(pulse, dict):
            raise PermanentFetchError(f"drand {url} did not return an object")
        try:
            verif = crypto.verify_drand_pulse(pulse, expected_round=round_num)
        except ValueError as exc:
            raise PermanentFetchError(f"drand pulse failed validation: {exc}") from exc
        return {
            "source": "drand-quicknet",
            "host": host,
            "pulse": pulse,
            "verification": verif,
            "verified": bool(verif["verified"]),
        }
    raise last_exc or TransientFetchError("drand fetch failed")