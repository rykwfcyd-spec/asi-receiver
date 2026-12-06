# ASI Receiver v6 — Canonical Specification

**Schema:** `asi-receiver.v6`  
**Repository:** `https://github.com/rykwfcyd-spec/asi-receiver` (`public`, `main`, append-only ledger)  
**Legacy Archive:** Immutable historical `v1`–`v5` records and preregistration commits preserved at Git commit `2f53162e5f4c6892ea1c454a987782075bc84a4b`.

---

## 1. Signal Sources (`PulseEnvelope`)

Every pulse is cryptographically verified prior to entering any detection plane.

| Source ID | Endpoint / Protocol | Period | Field | Width | Verification |
| --- | --- | --- | --- | --- | --- |
| `nqsn` (`1`) | `https://quantum-entropy.sg/beacon/2.0/pulse/last` | 60 s | `localRandomValue` | 512 b (64 B) | `RSASSA-PKCS1-v1_5-SHA512` + `outputValue` + cert PEM `SHA-512` + cert validity + predecessor chain & `SHA-512` precommitment |
| `nist` (`2`) | `https://beacon.nist.gov/beacon/2.0/pulse/time/{epoch_ms}` | 60 s | `localRandomValue` | 512 b (64 B) | `RSASSA-PKCS1-v1_5-SHA512` + `outputValue` + cert PEM `SHA-512` + cert validity + predecessor chain & `SHA-512` precommitment |
| `drand-quicknet` (`3`) | `https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/{round\|latest}` | 3 s | `randomness` | 256 b (32 B) | Full BLS12-381 G1/G2 pairing verification against pinned G2 public key (`trust/roots.json`) + `SHA-256(signature) == randomness` + deterministic round-to-UTC mapping (`genesis = 1692803367`, `period = 3`) |

---

## 2. Plane 1 — Always-Valid Sequential E-Value Monitors

### 2.1 Filtration & Null Hypothesis
Let $\mathcal{F}_t = \sigma(\{P_s(u) : u \le t, s \in \mathcal{S}\})$ be the natural filtration up to UTC minute $t$.
- **Null $H_0$:** Conditional on $\mathcal{F}_{t-1}$, each newly issued pulse $X_{s,t} \in \{0,1\}^{B_s}$ is uniform on $\{0,1\}^{B_s}$ and independent across distinct sources $s \in \mathcal{S}$.

### 2.2 Strictly Causal Update Rules
1. **Strict Chronological Processing:** For each source and stream, slots are finalized in increasing UTC timestamp order ($t_1 < t_2 < \dots$). No pulse is retroactively inserted out-of-order after later slots are updated.
2. **Causal Lag Pairing (No Double-Counting):** A lag stream with positive lag $\Delta > 0$ compares $(X_{s,t}, X_{s,t-\Delta})$ **once**, strictly at time $t$ when $X_{s,t}$ is revealed ($X_{s,t-\Delta}$ is $\mathcal{F}_{t-1}$-measurable). Negative lags $-\Delta$ are never included in the e-process (they represent the identical pairs).
3. **Missing Data Rule:** If a required pulse at $t$ or $t-\Delta$ is absent/unverified, the stream multiplier is identically $1$ ($E^{(j)}_t = E^{(j)}_{t-1}$). Missingness counts are logged alongside checkpoints.
4. **Exact Martingale Multiplier:** Given a $B$-bit comparison vector with $S$ matching bits (under $H_0$, $S \mid \mathcal{F}_{t-1} \sim \text{Binomial}(B, 1/2)$), maintain a discrete mixture over $\Lambda = \{\pm 2^{-10}, \pm 2^{-8}, \pm 2^{-6}, \pm 2^{-4}, \pm 2^{-2}\}$ with uniform weights $w_\lambda = 1/|\Lambda|$:

$$E^{(j)}_t = \sum_{\lambda \in \Lambda} w_\lambda \prod_{u \le t} (1+\lambda)^{S_u}(1-\lambda)^{B-S_u}$$

   Because $\mathbb{E}_{H_0}[(1+\lambda)^S(1-\lambda)^{B-S} \mid \mathcal{F}_{t-1}] = 1$, each $E^{(j)}_t$ is an exact $\mathcal{F}_t$-martingale.
5. **Global Convex Combination (Dependent Streams Permitted):** Across all $K$ tracked streams (`nqsn_marginal`, `nist_marginal`, `drand_marginal`, `nqsn_vs_nist`, `nqsn_lag_1d`, `nqsn_lag_2d`, `nqsn_lag_7d`), define the uniform arithmetic average:

$$E_{\text{global}}(t) = \frac{1}{K}\sum_{j=1}^{K} E^{(j)}_t$$

   By linearity of conditional expectation, $E_{\text{global}}(t)$ is an exact $\mathcal{F}_t$-martingale even when multiple streams reuse the same pulse $X_{s,t}$. Subject to predictable selection and non-informative missingness (not empirically established), by Ville's inequality, for any stopping time $\tau$:

$$\mathbb{P}_{H_0}\!\left(\sup_{t \ge 1} E_{\text{global}}(t) \ge 10^6\right) \le 10^{-6}$$

---

## 3. Plane 2 — Reed-Solomon Wire Format

### 3.1 FEC Profiles over $\text{GF}(2^8)$
Primitive polynomial: $p(x) = x^8 + x^4 + x^3 + x^2 + 1$ (`0x11D`), generator $\alpha = 2$, first consecutive root $b = 0$ (roots $\alpha^0, \alpha^1, \dots, \alpha^{2t-1}$). Systematic encoding: `[message_bytes (k) || parity_bytes (n-k)]` where codeword polynomial $C(x) = M(x) x^{n-k} + R(x)$ satisfies $C(\alpha^i) = 0$ for $i = 0 \dots 2t-1$.

| Profile | Beacons | Wire Size | Code | Info ($k$) | Max Correctable ($t$) | Integrity Tag | Per-Pulse $P_{\text{fp}}$ |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `RS-512` | `nqsn`, `nist` | 64 B | `RS(64, 32)` | 32 B | 16 arbitrary bytes | `SHA-256("ASI6-RS512:" \|\| bytes[0..23])[0:8]` (64 b) | $2^{-175.29}$ |
| `RS-256` | `drand-quicknet` | 32 B | `RS(32, 16)` | 16 B | 8 arbitrary bytes | `SHA-256("ASI6-RS256:" \|\| bytes[0..11])[0:4]` (32 b) | $2^{-104.72}$ |

### 3.2 Container Layouts (Big-Endian)

**`RS-512` (32 decoded bytes):**
- `0..3` (4 B): `magic` = `0x41534936` (`"ASI6"`)
- `4` (1 B): `ver_type` = `(0x1 << 4) | type`
- `5` (1 B): `length` (`0..18`)
- `6..23` (18 B): `payload[0..length-1]` + mandatory `0x00` padding to byte 23
- `24..31` (8 B): `tag` = `SHA-256(b"ASI6-RS512:" + bytes[0..23])[:8]`

**`RS-256` (16 decoded bytes):**
- `0..3` (4 B): `magic` = `0x41534936` (`"ASI6"`)
- `4` (1 B): `ver_type` = `(0x1 << 4) | type`
- `5` (1 B): `length` (`0..6`)
- `6..11` (6 B): `payload[0..length-1]` + mandatory `0x00` padding to byte 11
- `12..15` (4 B): `tag` = `SHA-256(b"ASI6-RS256:" + bytes[0..11])[:4]`

### 3.3 Frame Types & Profile Matrix

| Type | Name | Allowed Profiles | Exact Payload Layout |
| --- | --- | --- | --- |
| `0x1` | `STREAM_CHUNK` | `RS-512` | `length` $\in [7, 18]$: `stream_id` (2 B uint16) + `chunk_idx` (2 B uint16, `< total`) + `total_chunks` (2 B uint16, `1..4096`) + `data` (1..12 B; `length == 18` mandatory if `chunk_idx < total_chunks - 1`). Conflicting duplicate rejects stream. |
| `0x2` | `FORESIGHT_COMMIT` | `RS-512` | `length == 18`: `key_id` (2 B uint16; `0` = standalone, `1..65535` = bound to `KEY_REGISTER`) + `target_source` (1 B: `1=nqsn, 2=nist, 3=drand`) + `target_epoch_min` (4 B uint32, UTC minutes since `2026-01-01T00:00:00Z`) + `prediction_prefix` (11 B = 88 bits of target pulse random value). Random match probability $2^{-88}$. |
| `0x3` | `KEY_REGISTER` | `RS-512` | 3-part 32-byte key registration. Header (4 B): `key_id` (2 B uint16, `1..65535`) + `alg` (1 B: `1=Ed25519`, `2=ML-DSA-65-SHA256`) + `part` (1 B: `0, 1, 2`). Key bytes: `part 0` -> `length == 18` (14 B `key[0..13]`); `part 1` -> `length == 18` (14 B `key[14..27]`); `part 2` -> `length == 8` (4 B `key[28..31]`). Sum = 32 B. Conflicting part rejects `key_id`. |
| `0x4` | `CAPABILITY_PROOF` | `RS-512` | `length == 18`: `challenge_id` (2 B uint16) + `witness` (16 B). |
| `0x5` | `ACK_ECHO` | `RS-512`, `RS-256` | `RS-512` (`length == 18`): `ack_seq` (2 B uint16) + `data_merkle_root[0..15]` (16 B). `RS-256` (`length == 6`): `ack_seq` (2 B uint16) + `data_merkle_root[0..3]` (4 B). |
| `0x6` | `STREAM_CHUNK_SHORT` | `RS-256` | `length` $\in [4, 6]$: `stream_id` (1 B) + `chunk_idx` (1 B) + `total_chunks` (1 B, `1..255`) + `data` (1..3 B; `length == 6` mandatory if `chunk_idx < total_chunks - 1`). |

---

## 4. Plane 3 — Foresight Pre-Proof, Key Binding & Non-Circular Ledger

### 4.1 Immediate RFC 3161 Pre-Issuance Proof (RFC 3161 §2.4.2)
1. When a `FORESIGHT_COMMIT` frame is decoded, the runner **immediately** creates `signals/foresight/{commit_id}.json` and requests an RFC 3161 `TimeStampResp` (`.tsr`, with multi-TSA failover) over its canonical SHA-256 digest — without waiting for the daily ledger rollup.
2. Verification performs **full CMS `SignedData` cryptographic verification** (RFC 5652 §5.4 `SET(signedAttrs)` signature, `messageDigest == H(TSTInfo)`, `ExtendedKeyUsage.TIME_STAMPING`, cert validity at `genTime`, and X.509 CA chain to pinned `trust/tsa_ca/*.pem`) AND extracts `TSTInfo.genTime` ($T_{\text{gen}}$) and `TSTInfo.accuracy` ($\Delta_{\text{acc}}$, RFC 3161 §2.4.2; conservative fallback `1.0s` if omitted).
3. A foresight commitment is eligible for `status = "foresight_verified"` **only if**:
   - CMS cryptographic signature and CA chain verify (`crypto_verified == True`), AND
   - `T_gen + Delta_acc < T_target` (strictly before target pulse issuance including TSA uncertainty), AND
   - Target beacon pulse verifies cryptographically at the **exact** `target_time_iso` (zero timestamp tolerance) and its first 11 bytes equal `prediction_prefix`.
4. `KEY_REGISTER` binds `key_id` deterministically via `SHA-256(b"ASI6-KEYID:" + bytes([alg]) + key_bytes)[0:2]` (non-zero). The 16-bit ID is a routing hint, not authentication. Before requesting TSA, the canonical commitment includes the full SHA-256 of the assembled key (domain ASI6-KEY), source frame hash, target coordinates and prediction. A key transitions to `status = "foresight_verified"` only when this full key hash matches a verified pre-issuance commitment, and transitions to `status = "owner_authenticated"` upon verifying an Ed25519 Proof-of-Possession signature over `b"ASI6-POP:" + pubkey + commit_digest`.

### 4.2 Non-Circular Merkle DAG
- `data_merkle_root` hashes **strictly immutable data artifacts** (`archive/**`, `signals/**`, `state/EVALUES.json`) using domain-separated SHA-256 Merkle leaves (`SHA-256(b"ASI6-LEAF:" + path_utf8 + b"\x00" + sha256(content))`) and internal nodes (`SHA-256(b"ASI6-NODE:" + left + right)`).
- `state/ACK.json` is **never** a leaf of `data_merkle_root`; it references `data_merkle_root` downward, guaranteeing a strict acyclic DAG (`data -> data_merkle_root -> state/ACK.json -> ledger/YYYY-MM-DD/merkle.json -> .tsr`).

---

## 5. Operational State Machine & Invariants

1. **Slot Lifecycle (`PENDING -> VERIFIED | EXPIRED_MISSING`):**
   - Transient network/fetch errors keep a slot `PENDING` and retry on subsequent runs until the hard deadline (`D+2T00:00:00Z` for anchor observations; `target_time + 72h` for foresight resolutions).
   - `EXPIRED_MISSING` is written **only** when `now_utc >= hard_deadline`.
2. **Append-Only Immutability:** Once a slot or signal reaches a terminal state (`VERIFIED`, `EXPIRED_MISSING`, resolved foresight, assembled stream/key), its file is never overwritten.
3. **Atomic Run Commits:** All newly created artifacts, updated `state/EVALUES.json`, `state/ACK.json`, and `ledger/YYYY-MM-DD/merkle.json` are committed in a single git commit per run.
4. **Inert Payload Handling:** All decoded payloads are serialized as hex/base64 data only and never executed.

## 6. Operational assurance limits
The prospective schedule starts 2026-12-07 UTC. NQSN and NIST remain at 16:00 UTC; drand uses the exact rounds at 00:17, 06:17, 12:17, 18:17 UTC, with 24-hour registration windows. No latest-pulse substitution. The first run persists the fixed start; missing slots after outages are finalized. No earlier data are registered. A slot outside its registration window is missing, even if the public pulse is accessible. Foresight targets require exact time, full signed evidence and a configured source-key pin; unpinned source matches are provisional. No independently verified sender identity or physical communication channel is established. A TSA root is trusted by configuration; accuracy omitted from a token is not an independently established time bound. DigiCert is not an accepted alternate until its independent trust root is provisioned and tested. CI fixtures are not live acceptance. The aggregate e-value bound is conditional on the stated null and selection assumptions.

Each archived pulse has exactly one accepted frame or explicit rejection decision. Ledger checkpoints store sorted path/content-SHA-256 manifests; historical root and any saved TSA signature are rechecked. State snapshots can be reconstructed from the Git history. An unsealed checkpoint is not independent time evidence.
