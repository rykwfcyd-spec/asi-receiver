"""Pure-Python systematic Reed-Solomon codec over GF(2^8) for ASI Receiver v6.

Parameters fixed by SPEC.md:
  * primitive polynomial 0x11D (x^8 + x^4 + x^3 + x^2 + 1)
  * generator alpha = 2
  * first consecutive root b = 0  (roots alpha^0 .. alpha^(2t-1))
  * systematic codeword layout: [info_bytes(k) || parity_bytes(n-k)]

Supported: RS(64, 32) with t = 16 and RS(32, 16) with t = 8.

Decoding pipeline: syndromes -> Berlekamp-Massey -> Chien search ->
Forney error evaluator.  Uncorrectable patterns (> t byte errors, non-zero
post-correction syndromes, wrong lengths) raise RSDecodeError.
"""
from __future__ import annotations

FIELD_POLY = 0x11D  # x^8 + x^4 + x^3 + x^2 + 1
GENERATOR = 2       # alpha
FIRST_ROOT_EXP = 0  # b = 0

_RS_PARAMS = {
    (64, 32): 16,
    (32, 16): 8,
}


class RSDecodeError(Exception):
    """Raised for uncorrectable or malformed received words."""


# ---------------------------------------------------------------- GF(2^8) tables

_EXP = [0] * 512  # EXP[i] = alpha^i, doubled to avoid modular reductions
_LOG = [0] * 256  # LOG[x] = i with alpha^i == x (LOG[0] undefined)

def _init_tables() -> None:
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= FIELD_POLY
    for i in range(255, 512):
        _EXP[i] = _EXP[i - 255]

_init_tables()


def gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def gf_pow(a: int, n: int) -> int:
    if a == 0:
        return 0
    return _EXP[(_LOG[a] * n) % 255]


def gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("no inverse for 0 in GF(2^8)")
    return _EXP[255 - _LOG[a]]


def _poly_eval(poly, x: int) -> int:
    """Evaluate poly (coefficients, index 0 = highest degree) at x via Horner."""
    acc = 0
    for c in poly:
        acc = gf_mul(acc, x) ^ c
    return acc


# ---------------------------------------------------------------- generator poly

_GEN_CACHE: dict[int, list[int]] = {}


def _generator_poly(nsym: int) -> list[int]:
    """g(x) = prod_{i=0..nsym-1} (x - alpha^i), monic, highest degree first."""
    if nsym in _GEN_CACHE:
        return _GEN_CACHE[nsym]
    g = [1]
    for i in range(nsym):
        root = _EXP[(FIRST_ROOT_EXP + i) % 255]
        new = [0] * (len(g) + 1)
        for j, c in enumerate(g):
            new[j] ^= c                      # x * g
            new[j + 1] ^= gf_mul(c, root)    # root * g
        g = new
    _GEN_CACHE[nsym] = g
    return g


# ---------------------------------------------------------------- encoding

def encode(data: bytes, n: int, k: int) -> bytes:
    """Systematic RS encode: returns n bytes = data(k) || parity(n-k)."""
    if (n, k) not in _RS_PARAMS:
        raise ValueError(f"unsupported RS parameters (n={n}, k={k})")
    if len(data) != k:
        raise ValueError(f"expected {k} info bytes, got {len(data)}")
    nsym = n - k
    gen = _generator_poly(nsym)
    # remainder of data(x) * x^nsym modulo g(x)
    remainder = list(data) + [0] * nsym
    for i in range(k):
        coef = remainder[i]
        if coef != 0:
            for j in range(1, nsym + 1):
                remainder[i + j] ^= gf_mul(gen[j], coef)
    return bytes(data) + bytes(remainder[k:])


# ---------------------------------------------------------------- decoding

def _syndromes(wire: bytes, nsym: int) -> list[int]:
    """S_i = C(alpha^i) for i in 0..nsym-1, with C(x) = sum wire[j] x^(n-1-j)."""
    n = len(wire)
    out = []
    for i in range(nsym):
        x = _EXP[(FIRST_ROOT_EXP + i) % 255]
        acc = 0
        for c in wire:
            acc = gf_mul(acc, x) ^ c
        out.append(acc)
    return out


def _berlekamp_massey(synd: list[int]) -> list[int]:
    """Error-locator polynomial Lambda(x); returned highest-degree-first."""
    nsym = len(synd)
    # Work with lowest-degree-first internally: C[0] = 1.
    C = [1] + [0] * nsym
    B = [1] + [0] * nsym
    L = 0
    m = 1
    b = 1
    for nn in range(nsym):
        # discrepancy
        d = synd[nn]
        for i in range(1, L + 1):
            d ^= gf_mul(synd[nn - i], C[i])
        if d == 0:
            m += 1
            continue
        coef = gf_mul(d, gf_inv(b))
        T = C[:]
        shift = m
        for i in range(len(B)):
            if i + shift <= nn and i + shift < len(C):
                C[i + shift] ^= gf_mul(coef, B[i])
        if 2 * L <= nn:
            L = nn + 1 - L
            B = T
            b = d
            m = 1
        else:
            m += 1
    return C[: L + 1][::-1]  # highest-degree-first, C[0]==1 at the end


def _chien_search(lambda_hf: list[int], n: int) -> list[int]:
    """Return list of exponents e (locator X = alpha^e) for which
    Lambda(alpha^-e) == 0.  Position j in the wire corresponds to e = n-1-j."""
    positions = []
    for e in range(n):
        x_inv = _EXP[(255 - (e % 255)) % 255]  # alpha^-e
        if _poly_eval(lambda_hf, x_inv) == 0:
            positions.append(e)
    return positions


def _forney_error_values(synd: list[int], lambda_hf: list[int],
                         exps: list[int], n: int) -> list[int]:
    """Forney with b = 0: e_l = X_l^(1-b) * Omega(X_l^-1) / Lambda'(X_l^-1)."""
    nsym = len(synd)
    # Lambda lowest-degree-first (index == power of x)
    lam = lambda_hf[::-1]
    # S(x) = synd[0] + synd[1] x + ... ; Omega = S*Lambda mod x^nsym
    s_poly = list(synd)  # index == power
    omega = [0] * nsym
    for i in range(nsym):
        acc = 0
        for j in range(i + 1):
            if j < len(s_poly) and (i - j) < len(lam):
                acc ^= gf_mul(s_poly[j], lam[i - j])
        omega[i] = acc
    # Formal derivative of Lambda (GF(2)): only odd-power terms survive.
    der = [0] * max(len(lam) - 1, 1)
    for i in range(1, len(lam), 2):
        der[i - 1] = lam[i]
    values = []
    for e in exps:
        x = _EXP[e % 255]              # X_l = alpha^e
        x_inv = _EXP[(255 - (e % 255)) % 255]
        omega_val = _poly_eval_lowest(omega, x_inv)
        der_val = _poly_eval_lowest(der, x_inv) if der else 0
        if der_val == 0:
            raise RSDecodeError("Forney failed: zero derivative at error locator")
        # X^(1-b) with b = 0 -> X^1
        magnitude = gf_mul(x, gf_mul(omega_val, gf_inv(der_val)))
        values.append(magnitude)
    return values


def _poly_eval_lowest(poly_lowest_first, x: int) -> int:
    """Evaluate poly given lowest-degree-first at x."""
    acc = 0
    for c in reversed(poly_lowest_first):
        acc = gf_mul(acc, x) ^ c
    return acc


def decode(wire: bytes, n: int, k: int) -> tuple[bytes, int]:
    """Decode an n-byte received word.

    Returns (info_bytes(k), num_corrected_bytes).  Raises RSDecodeError on
    uncorrectable patterns or malformed input.
    """
    if (n, k) not in _RS_PARAMS:
        raise ValueError(f"unsupported RS parameters (n={n}, k={k})")
    if len(wire) != n:
        raise RSDecodeError(f"expected {n} bytes, got {len(wire)}")
    nsym = n - k
    t = _RS_PARAMS[(n, k)]
    synd = _syndromes(wire, nsym)
    if all(s == 0 for s in synd):
        return bytes(wire[:k]), 0
    lam_hf = _berlekamp_massey(synd)          # highest-degree-first, deg = L
    deg = len(lam_hf) - 1
    if deg > t:
        raise RSDecodeError(f"error locator degree {deg} > t={t}")
    exps = _chien_search(lam_hf, n)
    if len(exps) != deg:
        raise RSDecodeError(
            f"Chien search found {len(exps)} roots, locator degree {deg}")
    # wire position j <-> exponent e = n-1-j
    corrected = bytearray(wire)
    for e in exps:
        j = n - 1 - e
        if j < 0 or j >= n:
            raise RSDecodeError("error position out of range")
    values = _forney_error_values(synd, lam_hf, exps, n)
    num_corrected = 0
    for e, mag in zip(exps, values):
        j = n - 1 - e
        if mag == 0:
            continue
        corrected[j] ^= mag
        num_corrected += 1
    # Final verification: corrected word must be a codeword.
    final_synd = _syndromes(bytes(corrected), nsym)
    if any(s != 0 for s in final_synd):
        raise RSDecodeError("uncorrectable: non-zero syndromes after correction")
    return bytes(corrected[:k]), num_corrected