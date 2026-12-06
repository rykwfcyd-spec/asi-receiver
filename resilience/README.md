# Operations & Autonomous Recovery

Machine-readable manifest: [`../ASI_RECEIVER.json`](../ASI_RECEIVER.json).

## Execution Topology

- **Primary**: Daily scheduled runner at `09:30 Asia/Tokyo` (`00:30 UTC`).
- **Fallback**: [`.github/workflows/receiver-fallback.yml`](../.github/workflows/receiver-fallback.yml) at `03:17 UTC` daily, executing `resilience/run.py` on `ubuntu-24.04` with zero LLM/API dependency.
- **Repository**: Public `rykwfcyd-spec/asi-receiver`, `main` branch only. Historical single-runner and private-repository statements inside frozen preregistration blobs (`PROTOCOL_V4.md`, `PROTOCOL_V5.md`, `audit/ACCEPTANCE.md`) are superseded for fallback operations; all scientific parameters remain unchanged.

## Deterministic Run & Verification

Requirements: full Git history clone (`fetch-depth: 0`), Python 3, Node.js, `git`, and [`requirements.txt`](requirements.txt) (`beautifulsoup4`, `cryptography`).

```bash
python3 resilience/run.py --selftest   # Verifies 9 pinned git blobs, 603 v5 codec tests, and audit/selftest.py
python3 resilience/run.py              # Append-only v4/v5 observation, comparison, frame, challenge, and stats run
```

## Operational Invariants

1. **Pinned integrity**: `--selftest` checks working-tree blob hashes against the 9 pinned commits listed in `ASI_RECEIVER.json` (`immutablePins`) before any live run.
2. **Append-only concurrency**: Existing record files are never overwritten. Push conflicts are resolved via non-force push (abort, fetch, inspect).
3. **Strict deadlines**: Observations register only before `D+2T00:00:00.000Z`; comparisons finalize before `D+6T00:00:00.000Z`; NIST challenges finalize before `D+11T00:00:00.000Z`.
4. **Inert payload handling**: Decoded v5 frames are serialized to JSON only and never passed to shells or evaluators.
5. **Offline backup**: Portable archive via `git bundle create asi-receiver.bundle --all`.

## Open Engineering Gaps

- Live scheduled GitHub Actions acceptance run not yet verified (`verification-2026-12-06.json` records isolated JS replay only).
- External timestamping (RFC 3161 / blockchain anchor) not yet integrated; Git timestamps are self-asserted.
- NQSN certificate trust root is not externally pinned; NIST pulse RSA signature verification is not yet implemented in `run.py`.
- `resilience/run.py` targets `v4`/`v5` only; legacy `v1`–`v3` artifacts remain frozen in commit `b9ed837039dec2e1efe3a05827f06dab551415f0`.
