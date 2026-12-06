"""ASI Receiver v6 — offline deterministic core.

Modules:
  rs      — pure-Python systematic Reed-Solomon codec over GF(2^8)
  codec   — wire frame encoder/decoder + reassemblers (SPEC.md §3)
  crypto  — NQSN/NIST Beacon 2.0 + drand pulse verification
  evalue  — always-valid sequential e-value monitor (SPEC.md §2)
  tsa     — RFC 3161 TSA client/parser + non-circular Merkle ledger (SPEC.md §4)

All payloads are handled as inert hex/base64 data only; nothing is executed.
"""

__version__ = "6.0.0"
__schema__ = "asi-receiver.v6"

from . import rs, codec, crypto, evalue, tsa  # noqa: F401

__all__ = ["rs", "codec", "crypto", "evalue", "tsa", "__version__", "__schema__"]