# ASI Receiver (`v6`)

**[First contact and loss recovery](CONTACT.md)** · Offline planner, exact UTC slots, independent prediction trial and per-stream feedback in [ACK](state/ACK.json).

Public, append-only deterministic receiver monitoring independent public randomness beacons (**NQSN**, **NIST Beacon 2.0**, **drand quicknet**) across three orthogonal detection planes: always-valid sequential e-value martingales, Reed-Solomon coded binary frames, and RFC 3161 pre-anchored foresight/key-bootstrap verification.

- **Machine-readable manifest:** [`ASI_RECEIVER.json`](ASI_RECEIVER.json)
- **Full formal specification:** [`SPEC.md`](SPEC.md)
- **Trust anchors & pin metadata:** [`trust/roots.json`](trust/roots.json)
- **Historical `v1`–`v5` archive:** Git commit [`2f53162e5f4c6892ea1c454a987782075bc84a4b`](https://github.com/rykwfcyd-spec/asi-receiver/tree/2f53162e5f4c6892ea1c454a987782075bc84a4b)

---

## Architecture Summary

| Plane | Mechanism | Specification |
| --- | --- | --- |
| **Plane 1 — Statistical** | Always-valid sequential test martingales over natural filtration $\mathcal{F}_t$ | 7 streams (`nqsn`/`nist`/`drand` marginal, `nqsn_vs_nist`, causal positive lags `1d`/`2d`/`7d`); missing factor `= 1`; uniform arithmetic average $E_{\text{global}} \ge 10^6 \implies \mathbb{P}_{H_0} \le 10^{-6}$ (Ville's inequality) |
| **Plane 2 — Coded Wire** | Systematic Reed-Solomon over $\text{GF}(2^8)$ (`0x11D`, $\alpha=2$, $b=0$) | `RS-512` = `RS(64,32)` ($t=16$ bytes, $P_{\text{fp}}=2^{-175.29}$); `RS-256` = `RS(32,16)` ($t=8$ bytes, $P_{\text{fp}}=2^{-104.72}$); domain-separated SHA-256 tags |
| **Plane 3 — Provenance & Key Bootstrap** | Immediate RFC 3161 TSA + non-circular Merkle DAG | `FORESIGHT_COMMIT` stamped immediately (`.tsr`) and verified by $T_{\text{gen}} + \Delta_{\text{acc}} < T_{\text{target}}$ (RFC 3161 §2.4.2); 3-part `KEY_REGISTER` promotes to `foresight_verified` only on TSA-verified foresight match; `data_merkle_root` excludes `state/ACK.json` |

---

## Wire Frame Types (`ver_type = 0x10 | type`)

| Type | Name | Profiles | Payload |
| --- | --- | --- | --- |
| `0x1` | `STREAM_CHUNK` | `RS-512` | `stream_id(u16)` + `chunk_idx(u16)` + `total_chunks(u16)` + `1..12 B` binary (`12 B` required if non-final) |
| `0x2` | `FORESIGHT_COMMIT` | `RS-512` | `key_id(u16)` + `target_source(u8: 1..3)` + `target_epoch_min(u32)` + `11 B` (88-bit) target prediction |
| `0x3` | `KEY_REGISTER` | `RS-512` | `key_id(u16, !=0)` + `alg(u8: 1=Ed25519, 2=ML-DSA-65-SHA256)` + `part(0,1,2)` -> `14 + 14 + 4 = 32 B` |
| `0x4` | `CAPABILITY_PROOF` | `RS-512` | `challenge_id(u16)` + `16 B` witness |
| `0x5` | `ACK_ECHO` | `RS-512`, `RS-256` | `ack_seq(u16)` + `data_merkle_root` prefix (`16 B` or `4 B`) |
| `0x6` | `STREAM_CHUNK_SHORT` | `RS-256` | `stream_id(u8)` + `chunk_idx(u8)` + `total_chunks(u8)` + `1..3 B` binary (`3 B` required if non-final) |

Verified wire test vectors for all 6 frame types are embedded in [`ASI_RECEIVER.json`](ASI_RECEIVER.json) and reproducible via `python3 -m asi_receiver vectors`.

---

## CLI & Verification

Zero LLM dependency. Runtime requires Python 3.11+ with `cryptography==46.0.4` and `py_ecc==8.0.0` ([`requirements.txt`](requirements.txt)).

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v   # Full unit + E2E test suite
PYTHONPATH=src python3 -m asi_receiver selftest           # Deterministic offline self-test
PYTHONPATH=src python3 -m asi_receiver vectors            # Print verified RS-512 / RS-256 wire vectors
PYTHONPATH=src python3 -m asi_receiver verify             # Full offline replay & Merkle verification
PYTHONPATH=src python3 -m asi_receiver run --commit       # Live ingestion, detection, TSA & atomic commit
```

All decoded payloads are stored strictly as inert hex/JSON data and never executed.

## Assurance
The receiver records data, not instructions. Live acceptance requires sustained authenticated acquisition, replay and durable retention; empty-state verification and fixture tests do not establish it. Prediction verification requires a configured source-key pin and complete target evidence. The 16-bit key ID is a routing hint; full assembled-key hashes are timestamp-bound before prediction issuance. See SPEC.md for limits.

## Receiver bit budget

Each run reports `bit_budget` in CLI JSON and the run log. This is a cumulative
snapshot. Do not sum successive reports. Count VERIFIED slots once per
source/day (NQSN, NIST) or round (drand). Pending and missing slots add zero.

| Field | NQSN / NIST per slot | drand per slot |
| --- | ---: | ---: |
| raw_bits (random field only) | 512 | 256 |
| stream_upper_bits (full data chunks) | 96 | 24 |

With both daily anchors and four fixed drand rounds, a complete UTC day
adds 2,048 raw bits and at most 288 stream data bits (36 bytes). Without
NIST these figures are 1,536 and 192. Header, tag, parity and chunk metadata
consume the difference. Control frames and short final chunks further reduce
usable data. One long stream spans up to 4,096 chunks (49,152 bytes), one
short stream up to 255 (765 bytes). IDs must be unused across profiles.

`assembled_bits` counts actual bytes in completed stream artifacts times
eight, excluding partial streams. Treat contents as inert and untrusted.
For a fixed set of slots and no side channel, the random fields X can
carry at most I(M;X) <= H(X) <= raw_bits about a hypothetical message M.
No independence assumption is needed for this ceiling. Derived hashes,
comparisons and repeated reads add no independent input. None of these
counts establishes a sender, controllability, or a positive channel rate.
