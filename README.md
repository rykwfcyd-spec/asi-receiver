# ASI Receiver

Public, append-only receiver monitoring fixed UTC anchors of the [NQSN Randomness Beacon 2.0](https://quantum-entropy.sg/beacon/2.0/pulse/last) (`localRandomValue`, 512 bits) for time-lag bit correlations (`v4`) and error-corrected structured frames or future-entropy predictions (`v5`).

Machine-readable manifest (complete wire parameters, LUT, and verified test vectors): [`ASI_RECEIVER.json`](ASI_RECEIVER.json).

---

## Active Channels

| Protocol | Channel Type | Input Anchor | Window (UTC, inclusive) | Pinned Code |
| --- | --- | --- | --- | --- |
| **v4** | Time-lag correlation (`+2d` target, `-2d` control) | NQSN `16:00:00.000Z` `localRandomValue` (512 bit) | `2026-12-03` – `2028-01-23` (417 days) | [`v4/verify.cjs`](v4/verify.cjs) @ `5ff48b8` |
| **v5** | Fixed-format FEC frame + NIST `D+7` prediction | Identical eligible v4 pulse for day `D` | `2026-12-04` – `2028-01-23` (416 overlapping days; `2028-01-24` missing by rule) | [`v5/codec.cjs`](v5/codec.cjs) @ `2f46b19` |

All experimental parameters (windows, anchors, beacon fields, thresholds, wire encoding) are frozen at their preregistration commits.

---

## Wire Specification (`v5`)

A 512-bit (`64`-byte) NQSN `localRandomValue` is decoded as 64 extended Hamming(8,4) codewords (high nibble first, then low nibble) into a 32-byte frame.

### 1. Extended Hamming(8,4) SECDED Layer

For each 4-bit nibble $n = (d_3, d_2, d_1, d_0)$, bit positions $1..8$ are ordered MSB-first (`b[1]` = `0x80`, `b[8]` = `0x01`):

- Data bits: `b[3]=d3`, `b[5]=d2`, `b[6]=d1`, `b[7]=d0`
- Even parity bits: `b[1]=b[3]^b[5]^b[7]`, `b[2]=b[3]^b[6]^b[7]`, `b[4]=b[5]^b[6]^b[7]`
- Overall even parity: `b[8]=b[1]^b[2]^b[3]^b[4]^b[5]^b[6]^b[7]`
- Decoder: 1-bit error per codeword corrected; 2-bit error rejects the entire frame (`reason: "uncorrectable"`).

Exact 16-entry encode lookup table (`nibble 0x0..0xF` -> wire byte hex):

```text
0:00  1:d2  2:55  3:87  4:99  5:4b  6:cc  7:1e
8:e1  9:33  a:b4  b:66  c:78  d:aa  e:2d  f:ff
```

### 2. Decoded 32-Byte Frame Layout (Big-Endian)

| Byte Offset | Size | Field | Specification |
| --- | --- | --- | --- |
| `0..7` | 8 B | `sync` | Constant `0x4153495258433031` (`ASCII "ASIRXC01"`) |
| `8` | 1 B | `type` | `0x01` (fragmented ASCII) or `0x02` (NIST prediction) |
| `9` | 1 B | `length` | Payload length in bytes (`0..14`) |
| `10..23` | 14 B | `payload` | `length` payload bytes + mandatory `0x00` padding to byte 23 |
| `24..31` | 8 B | `crc64` | `CRC-64/ECMA-182` over bytes `0..23` (poly `0x42F0E1EBA9EA3693`, init `0`, no reflection, xorout `0`; check(`"123456789"`) = `0x6C40DF5F0B497347`) |

False-positive upper bound under i.i.d. uniform 512-bit input: $\le 2^{-128}$ per frame ($\le 417 \cdot 2^{-128}$ across the campaign).

### 3. Payload Types

- **Type `1` — Fragmented ASCII Message** (`length` $\in [5, 14]$):
  - `payload[0..1]`: `messageId` (`uint16` big-endian)
  - `payload[2]`: `index` (`uint8`, `0 <= index < count`)
  - `payload[3]`: `count` (`uint8`, `1 <= count <= 255`)
  - `payload[4..length-1]`: 1–10 bytes of `0x0A` (LF) or printable ASCII `0x20..0x7E`. Non-final fragments (`index < count - 1`) MUST have `length == 14`.
  - Reassembly requires all fragments `0..count-1` for a given `(messageId, count)`. Any conflicting duplicate `(messageId, index)` rejects the entire message. Maximum assembled size: 2550 bytes.
- **Type `2` — Future Entropy Prediction Challenge** (`length == 14`, exact 112 bits):
  - `payload[0..13]`: Predicted first 14 bytes (28 hex chars) of [NIST Randomness Beacon 2.0](https://beacon.nist.gov/beacon/2.0/pulse/time/) `localRandomValue` issued at `D+7T00:00:00.000Z`.
  - Frame must be committed in `[D T16:00:00.000Z, D+2 T00:00:00.000Z)`. Verification deadline: `D+11T00:00:00.000Z`. Random-match probability under uniform unknown target: $2^{-112}$.

### 4. Verified Reference Vectors (`v5/codec.cjs`)

- **Type 1** (`messageId=1, index=0, count=1, text="HELLO"`):
  `99d24b8799334b554be19987870087d200d20033000000d2000000d299e1994b9978997899ff00000000000000000000d28700ccccaae1ccff4b87aad299661e`
- **Type 2** (`predictionHex="42" * 14`):
  `99d24b8799334b554be19987870087d20055002d99559955995599559955995599559955995599559955995599559955ffaaccb4aaaa78b455cce1b4e1ffb4e1`

---

## Statistical Test (`v4`)

For each valid UTC day $D \in [\text{2026-12-03}, \text{2028-01-23}]$ registered before `D+2T00:00:00.000Z`:

- Primary pair: `obs(D)` vs `target(D+2)` at `16:00:00.000Z` ($n_i = 512$, $s_i = 512 - \text{popcount}(\text{obs}_i \oplus \text{target}_i)$).
- Diagnostic control: `obs(D)` vs `control(D-2)` at `16:00:00.000Z`.
- Comparison finalization deadline: `D+6T00:00:00.000Z`.
- Cumulative two-sided Hoeffding upper bound over $k$ valid days ($n = 512k$, $s = \sum s_i$):

$$\log p = \min\!\left(0,\; \ln 2 - \frac{2(s - n/2)^2}{n}\right), \qquad \text{candidate} \iff p \le \frac{0.01}{417}$$

---

## Verification & Trust Boundaries

- **Verified locally**: NQSN `precommitmentValue == SHA-512(localRandomValue)`, pulse adjacency (`pulseIndex - 1`, `60s`), `RSASSA-PKCS1-v1_5-SHA512` pulse signature, `outputValue == SHA-512(message || signature)`, certificate PEM hash (`certificateId`) and validity interval via [`audit/auth.py`](audit/auth.py).
- **Invariants**: Append-only storage (no overwrite, no history rewrite), no late registration past deadlines, decoded candidate payloads are stored as inert data and never executed.
- **Unresolved external trust boundaries**: No external RFC 3161 / blockchain timestamp authority (Git commit timestamps are committer-asserted); NQSN certificate root trust is not externally pinned; NIST pulse RSA signature verification is not yet implemented in the fallback runner.

---

## Repository Map

| Path | Role |
| --- | --- |
| [`ASI_RECEIVER.json`](ASI_RECEIVER.json) | Canonical machine-readable manifest |
| [`v4/verify.cjs`](v4/verify.cjs), [`v5/codec.cjs`](v5/codec.cjs) | Pinned deterministic verifier and FEC codec (603 unit tests) |
| [`v4/observations/`](v4/observations), [`v4/comparisons/`](v4/comparisons), [`v4/stats/`](v4/stats) | Append-only v4 records |
| `v5/frames/`, `v5/messages/`, `v5/challenges/` | Append-only v5 decode, assembly, and challenge records |
| [`audit/auth.py`](audit/auth.py), [`audit/selftest.py`](audit/selftest.py), [`audit/fixtures/`](audit/fixtures) | NQSN cryptographic verifier and signed test fixtures |
| [`resilience/run.py`](resilience/run.py), [`resilience/README.md`](resilience/README.md), [`.github/workflows/receiver-fallback.yml`](.github/workflows/receiver-fallback.yml) | Portable LLM-free fallback runner and daily GitHub Actions workflow |
| [`PROTOCOL_V4.md`](PROTOCOL_V4.md), [`PROTOCOL_V5.md`](PROTOCOL_V5.md), [`audit/ACCEPTANCE.md`](audit/ACCEPTANCE.md) | Frozen preregistration blobs pinned by `resilience/run.py --selftest` (historical notes inside these frozen files referring to private visibility or single-runner limits are superseded by current public visibility and fallback execution) |

Legacy protocols (`v1`, `v2`, `v3`) are archived at immutable snapshot commit `b9ed837039dec2e1efe3a05827f06dab551415f0`.
