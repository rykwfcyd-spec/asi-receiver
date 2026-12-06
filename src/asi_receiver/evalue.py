"""Always-valid sequential e-value monitors for ASI Receiver v6 (SPEC.md §2).

Filtration discipline
---------------------
* Strict chronological order: every observation timestamp must be strictly
  greater than the stream's ``last_processed_ts``; violations raise
  ValueError (never silently reprocessed).
* Causal lag pairing: a lagged pair (X_{s,t}, X_{s,t-delta}) is compared
  exactly ONCE, at time t.  If the lagged partner has not been seen yet, the
  pair is simply not formed at t; when the partner arrives later it is never
  counted retroactively (negative lags are excluded).
* Missing data: multiplier is exactly 1 (E unchanged) and ``missing_count``
  increments.

Statistics
----------
Per stream j and step u with S_u matched bits out of B_s bits and
S_u | F_{t-1} ~ Binomial(B_s, 1/2) under H0, the mixture martingale is

    E^{(j)}_t = sum_lambda w_lambda * prod_{u<=t} (1+lambda)^{S_u} (1-lambda)^{B-S_u}

with LAMBDAS = {-2^-10, -2^-8, -2^-6, -2^-4, -2^-2, +2^-2, +2^-4, +2^-6,
+2^-8, +2^-10} and w_lambda = 1/|Lambda| = 1/10.  Wealth is stored per
lambda in log space (log-sum-exp form); ``stream_e`` re-expands the mixture.

The global e-value is the uniform average over the K = 7 streams

    nqsn_marginal, nist_marginal, drand_marginal, nqsn_vs_nist,
    nqsn_lag_1d, nqsn_lag_2d, nqsn_lag_7d

By Ville's inequality, P(sup_t global_e_t >= 1/x) <= 1/x under H0, so the
alert threshold ``global_e >= 1e6`` corresponds to a 1e-6 false-alarm bound.
"""
from __future__ import annotations

import math
from datetime import datetime, timezone

STREAM_NAMES = (
    "nqsn_marginal",
    "nist_marginal",
    "drand_marginal",
    "nqsn_vs_nist",
    "nqsn_lag_1d",
    "nqsn_lag_2d",
    "nqsn_lag_7d",
)
K_STREAMS = len(STREAM_NAMES)
ALERT_THRESHOLD = 1e6
DEFAULT_WEIGHT = 1.0 / 10.0
# exp() overflow guard for stream_e reporting (e^300 ~ 1.9e130 >> 1e6).
_LOG_CAP = 300.0

LAMBDAS = (
    -2**-2, -2**-4, -2**-6, -2**-8, -2**-10,
    2**-10, 2**-8, 2**-6, 2**-4, 2**-2,
)
assert len(LAMBDAS) == 10
assert all(1.0 + lam > 0.0 and 1.0 - lam > 0.0 for lam in LAMBDAS)

# per-lambda (log(1+lambda), log(1-lambda))
_LOG_FACTORS = {lam: (math.log(1.0 + lam), math.log(1.0 - lam)) for lam in LAMBDAS}


def _as_utc(ts) -> datetime:
    if not isinstance(ts, datetime):
        raise ValueError("timestamp must be a datetime")
    if ts.tzinfo is None:
        raise ValueError("timestamp must be timezone-aware")
    return ts.astimezone(timezone.utc)


def matched_bits_from_bytes(data: bytes) -> int:
    """S statistic for marginal streams: number of set bits (under H0 this is
    Binomial(8*len(data), 1/2))."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("data must be bytes")
    return sum(bin(b).count("1") for b in data)


def matched_bits_from_hex(x_hex: str, y_hex: str) -> int:
    """S statistic for comparison streams: count of bitwise-equal bits of two
    equal-length hex strings (under H0 Binomial(4*len(bytes), 1/2))."""
    if not isinstance(x_hex, str) or not isinstance(y_hex, str):
        raise ValueError("hex strings required")
    xb = bytes.fromhex(x_hex)
    yb = bytes.fromhex(y_hex)
    if len(xb) != len(yb):
        raise ValueError("hex strings must have equal length")
    n_bits = 8 * len(xb)
    xor = 0
    for a, b in zip(xb, yb):
        xor = (xor << 8) | (a ^ b)
    return n_bits - bin(xor).count("1")


class StreamMonitor:
    """One always-valid e-value stream over a binary comparison schedule."""

    def __init__(self, name: str, bits: int, lambdas=LAMBDAS,
                 weights=None):
        if name not in STREAM_NAMES and not name.startswith("custom:"):
            raise ValueError(f"unknown stream name {name!r}")
        if not isinstance(bits, int) or bits < 1:
            raise ValueError("bits must be a positive integer")
        self.name = name
        self.bits = bits
        self.lambdas = tuple(lambdas)
        self.weights = tuple(weights) if weights is not None else \
            tuple(DEFAULT_WEIGHT for _ in self.lambdas)
        if len(self.weights) != len(self.lambdas):
            raise ValueError("weights/lambdas length mismatch")
        self._log_e = {lam: 0.0 for lam in self.lambdas}
        self.last_processed_ts: datetime | None = None
        self.missing_count = 0
        self.update_count = 0

    # ------------------------------------------------------------------ core

    def _check_order(self, ts: datetime) -> datetime:
        ts = _as_utc(ts)
        if self.last_processed_ts is not None and ts <= self.last_processed_ts:
            raise ValueError(
                f"{self.name}: out-of-order timestamp {ts.isoformat()} "
                f"<= last {self.last_processed_ts.isoformat()}")
        self.last_processed_ts = ts
        return ts

    def observe(self, ts, s: int) -> float:
        """Record one comparison result S = s matched bits out of self.bits."""
        self._check_order(ts)
        if not isinstance(s, int) or not 0 <= s <= self.bits:
            raise ValueError(f"S={s} outside [0, {self.bits}]")
        for lam in self.lambdas:
            lp, lm = _LOG_FACTORS[lam]
            self._log_e[lam] += s * lp + (self.bits - s) * lm
        self.update_count += 1
        return self.stream_e

    def observe_missing(self, ts) -> float:
        """Missing pulse: multiplier is exactly 1 (E untouched)."""
        self._check_order(ts)
        self.missing_count += 1
        return self.stream_e

    # ------------------------------------------------------------------ values

    @property
    def stream_e(self) -> float:
        """Mixture value sum_lambda w_lambda * exp(log_e_lambda).

        Numerically stable: exponents are capped at _LOG_CAP so strongly
        biased streams cannot raise OverflowError.  Any term at/above the cap
        already dwarfs ALERT_THRESHOLD, so monotonicity of `alert` is kept.
        """
        m = max(self._log_e[lam] for lam in self.lambdas)
        if m <= _LOG_CAP:
            return math.fsum(w * math.exp(le) for w, le in
                             zip(self.weights, (self._log_e[lam]
                                                for lam in self.lambdas)))
        shifted = math.fsum(
            w * math.exp(min(le, _LOG_CAP) - _LOG_CAP)
            for w, le in zip(self.weights,
                             (self._log_e[lam] for lam in self.lambdas)))
        return math.exp(_LOG_CAP) * shifted

    @property
    def alert(self) -> bool:
        return self.stream_e >= ALERT_THRESHOLD

    # ------------------------------------------------------------------ state

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "bits": self.bits,
            "log_e": {repr(lam): self._log_e[lam] for lam in self.lambdas},
            "stream_e": self.stream_e,
            "last_processed_ts": (self.last_processed_ts.isoformat()
                                  if self.last_processed_ts else None),
            "missing_count": self.missing_count,
            "update_count": self.update_count,
            "alert": self.alert,
        }

    @classmethod
    def from_dict(cls, d: dict, bits: int | None = None) -> "StreamMonitor":
        m = cls(d["name"], bits if bits is not None else d["bits"])
        m._log_e = {lam: float(d["log_e"][repr(lam)]) for lam in m.lambdas}
        m.last_processed_ts = (datetime.fromisoformat(d["last_processed_ts"])
                               if d.get("last_processed_ts") else None)
        m.missing_count = int(d.get("missing_count", 0))
        m.update_count = int(d.get("update_count", 0))
        return m


class GlobalMonitor:
    """The K = 7 always-valid streams and their uniform-average global value."""

    def __init__(self, bits_by_stream: dict[str, int] | None = None):
        defaults = {
            "nqsn_marginal": 512,   # NQSN localRandomValue width
            "nist_marginal": 512,   # NIST localRandomValue width
            "drand_marginal": 256,  # drand randomness width
            "nqsn_vs_nist": 512,    # NQSN vs NIST localRandomValue (512-bit)
            "nqsn_lag_1d": 512,
            "nqsn_lag_2d": 512,
            "nqsn_lag_7d": 512,
        }
        if bits_by_stream:
            defaults.update(bits_by_stream)
        self.streams: dict[str, StreamMonitor] = {
            name: StreamMonitor(name, defaults[name]) for name in STREAM_NAMES
        }
        self.last_processed_ts: datetime | None = None

    def observe(self, name: str, ts, s: int | None = None,
                missing: bool = False) -> float:
        """Feed one stream in strictly increasing per-stream chronological order.
        Independent sources may advance at different cadences without blocking
        one another; each stream remains a valid F_t-martingale so the uniform
        arithmetic average global_e satisfies Ville's inequality (<= 1e-6)."""
        if name not in self.streams:
            raise ValueError(f"unknown stream {name!r}")
        ts = _as_utc(ts)
        mon = self.streams[name]
        if missing:
            if s is not None:
                raise ValueError("missing observations carry no S statistic")
            res = mon.observe_missing(ts)
        else:
            res = mon.observe(ts, s)
        if self.last_processed_ts is None or ts > self.last_processed_ts:
            self.last_processed_ts = ts
        return res

    @property
    def stream_e(self) -> dict[str, float]:
        return {name: mon.stream_e for name, mon in self.streams.items()}

    @property
    def global_e(self) -> float:
        """Uniform average over the K streams."""
        return math.fsum(mon.stream_e for mon in self.streams.values()) / K_STREAMS

    @property
    def alert(self) -> bool:
        return self.global_e >= ALERT_THRESHOLD

    def to_dict(self) -> dict:
        return {
            "schema": "asi-receiver.v6/evalues",
            "streams": {name: mon.to_dict() for name, mon in self.streams.items()},
            "global_e": self.global_e,
            "alert_threshold": ALERT_THRESHOLD,
            "alert": self.alert,
            "last_processed_ts": (self.last_processed_ts.isoformat()
                                  if self.last_processed_ts else None),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "GlobalMonitor":
        gm = cls()
        for name in STREAM_NAMES:
            sd = d["streams"][name]
            gm.streams[name] = StreamMonitor.from_dict(sd)
        gm.last_processed_ts = (datetime.fromisoformat(d["last_processed_ts"])
                                if d.get("last_processed_ts") else None)
        return gm