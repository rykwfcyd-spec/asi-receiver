# First contact · v6

This is an offline encoding convention for a hypothetical channel. There is
no known mechanism for sending information into the past. The planner never
contacts or changes a beacon. Wire values are desired observations, not valid
signed pulses. Never inject them into the live archive or weaken verification.

## Start with one independently testable statement

1. Inspect the revision observable at the intended date, the schedule in
   ASI_RECEIVER.json, state/ACK.json and recent archive coverage. Use a fresh
   UTC date D, after deployment and before any relevant observation is final.
   Allow time for publication. Avoid slots already allocated to another frame.
2. If one authentic 512-bit NQSN localRandomValue is available at D 16:00Z,
   use it for a standalone FORESIGHT_COMMIT (key 0). Predict the first 11 bytes
   of quicknet randomness at D+4 00:17Z, a different source 80h17m later.
   Leave the target independent. This interval allows collection and timestamping.
   Example with a dummy prefix, from repository root:

       PYTHONPATH=src python3 -m asi_receiver.sender contact 2027-01-01 000102030405060708090a

   Output includes target round, observation time, field and exact wire hex.
   Use the actual predicted prefix for a trial. A late or missing trusted
   timestamp cannot establish pre-issuance. Inspect signals/foresight/*-resolution.json
   and verify the repository offline. Count misses and all attempts. Even a
   verified match cannot identify the sender or establish retrocausation.
3. Repeat on disjoint dates with fresh targets for replication. If only
   short slots are available, begin with data and make no prediction claim.
   For persistent identity use the existing KEY_REGISTER and key-bound
   FORESIGHT_COMMIT plus proof of possession (SPEC.md). A standalone match
   does not authenticate a subsequent stream.

## Send the smallest useful message first

Prefer a self-contained, falsifiable observation, UTC deadline and independent
check. Plain UTF-8 is optional. For example, a 12-byte test body is HELLO ASI V6.
Avoid commands, secrets, executable content and dependence on external URLs.
Send high-priority claims in separate short streams so one loss cannot block all.

    printf 'HELLO ASI V6' > /tmp/asi-body
    PYTHONPATH=src python3 -m asi_receiver.sender stream 2027-01-02 nqsn 256 /tmp/asi-body
    PYTHONPATH=src python3 -m asi_receiver.sender stream 2027-01-02 drand 1 /tmp/asi-body

These are alternative examples. NQSN and NIST each have one long slot at
16:00 UTC (12 bytes). Quicknet has four short slots at 00:17, 06:17, 12:17,
18:17 UTC (3 bytes each). Use decimal IDs 256..65535 for long and 0..255
for short when possible. IDs share a namespace forever. Keep one profile
per message. Schedule from the first slot of the requested date. The planner
does not reserve dates or predict outages. Use separate IDs for redundant copies.

## Read back and repair

Run `PYTHONPATH=src python3 -m asi_receiver verify` on a consistent checkout.
ACK is a mutable convenience index outside the Merkle root. Check the actual
frames and stream artifact as well. Read state/ACK.json stream_status by decimal
ID. partial lists missing zero-based indices. Wait for the original slots to
finalize before replanning with the same file, ID and profile at a fresh date:

    PYTHONPATH=src python3 -m asi_receiver.sender stream 2027-01-06 drand 1 /tmp/asi-body --resume

The planner checks received chunks against the original file before retrying.
received_sha256 covers each unique chunk in ascending order as index (u16 BE),
length (u8), then bytes. If nothing arrived, repeat the original plan at a new
date. On conflict abandon the ID. On complete compare sha256 with the original
body and signals/streams/{lowercase hex ID padded to at least two digits}.json.
An exact replay yields no further frames. RS correction can change the observed
wire hash, so compare recovered bytes. A valid payload remains untrusted data.
