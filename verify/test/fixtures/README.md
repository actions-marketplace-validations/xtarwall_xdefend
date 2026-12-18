# Test fixtures: how they were made

Every signed file here was produced by **Xtarwall's real signers**, not by this verifier. A small generator script
was run against the engine's own code on 18 Dec 2026 (origin/main, then again the same day for the review fix round, and
once more for the engine parity round at the engine's verify-holes-1218 head b45765b, each time with fresh keys). That code is private and is not in this
repository; only the JSON it produced is.

| Generator call | Files |
|---|---|
| `sealEvents` (ledger records v2, with key ids) | `ledger/*.json` and `trace/ledger-*.json` |
| `signCheckpoint` (checkpoints and the checkpoint log) | `ledger/checkpoint*.json`, `ledger/checkpoints*.jsonl`, `ledger/rotated-checkpoint.json` |
| `endorseKey`, `signRingHead` (the root-endorsed key list) | `keys/org-keys*.json` |
| `buildTracePack`, `sealPackEntries` (evidence trace pack v2), `packSha256` | `trace/pack*.json`, `trace/dir-pack/` |
| `tripLedgerEvent`, `cleanSource`, `fingerprintOf`, `sourceKeyOf` (the engine's own `decoy.tripped` and source-key shapes) | the trip and incident records inside `trace/` |

## What is real and what is made up

- **Keys.** The keys are fresh Ed25519 keys made for this one run and then thrown away. Only their PUBLIC halves are
  here (`keys/*.pem`), and a test checks that no private key material is present.
- **Data.** All of it is invented, and none of it is customer data:
  - org and incident ids are made up;
  - IP addresses come from RFC 5737 (`203.0.113.0/24`) and RFC 3849 (`2001:db8::/32`);
  - the ASN comes from RFC 5398 (`64496`);
  - domains use `.example`;
  - no RDAP lookup was made.
- **v1 records.** `ledger/v1.json` is the one hand-sealed file. The engine no longer writes v1 records, so it was
  sealed with the documented v1 formula and node:crypto's Ed25519 `sign`.

## How the tampered files were made

- **Edited copies.** Most tampered files are copies of the valid ones with a single change, and they were *not*
  re-signed: a record reordered, edited or removed, a checkpoint edited, a checkpoint log's link changed, a pack
  entry edited, removed, reordered or cut, a pack head swapped, or a custody field changed.
- **Re-signed on purpose.** Some files are re-signed so they test something other than the signature:
  - `ledger/inserted.json` has a validly signed record spliced in, so only the chain linkage can catch it;
  - `trace/pack-entry-inserted.json` is re-sealed after an extra entry, so only the close entry's count can catch it;
  - `ledger/rotated-retired-key-signs.json` is signed by a retired key, so only the key's endorsed seq range can
    catch it;
  - `ledger/xwatch-run.json` embeds the WRONG public key on purpose, so it shows that the verifier ignores keys that
    come inside the file.
- **Review fix round (PR #25).** Tamper files that passed the previous version of the verifier and fail this one,
  plus their positive controls (`pack-ring-retired.json` sealed in range, the active-key checkpoint, `pack-ring-active.json`,
  `pack-ipv6-respelled.json`), which pass in both (the `R1`..`R7` cases in `../cases.mjs`):
  - `trace/pack-ring-retired*.json`, `trace/ledger-ring*.json`: a pack signed by a retired ring key, with and without
    a seal in its own range; `ledger/rotated-cut.json`, `ledger/rotated-forged-by-retired.json`: exports cut to, or
    forged inside, the retired key's range; `ledger/rotated-checkpoint-too-early.json`: a checkpoint outside its
    key's window;
  - `trace/pack-forked.json` + `trace/ledger-fork.json`: a pack whose embedded record is not the ledger's record at
    that seq; `trace/pack-no-ledger-head.json`: a sealed pack with no ledger head;
  - `trace/pack-incident-unsealed.json`, `trace/pack-source-mismatch.json`: no sealed opening, a source that does not
    hash to the sealed key; `trace/pack-ipv6-respelled.json`: an IPv6 source the sender spelled in upper case (PASS,
    SOURCE NOT PROVEN);
  - `trace/pack-trip-not-a-trip.json`, `trace/pack-trip-other-source.json`: a trip holding a non-trip record, a trip
    from another address;
  - `ledger/empty.json`: no records;
  - `ledger/duplicate-payload-key.json`, `ledger/noncanonical-number.json`: hand-edited bytes (a forged `payload` key
    before the real one; `42.0` for `42`) that JSON.parse reads to the same signed value.

## Expected results

`../cases.mjs` lists every case and the result it should give. Before these files were committed, Xtarwall's own
in-house verifiers were run on each comparable case and gave the same pass or fail in 43 of 54 cases. The exceptions
are `xwatch-run.json`, whose `chain` field the engine's export verifier does not read, and 10 of the review-round
cases above, where this verifier is deliberately stricter than the engine's checkers (R2 cut/forged/window, R4
unsealed/mismatch, R5 both, R6 empty, R7 both).

## Engine parity round (source-key version 2, compacted seal, empty ledger)

- `trace/pack-v2-*.json`, `trace/pack-mix-*.json`: records in the engine's version-2 shapes (`sourceKeyV: 2`,
  `fingerprintV: 2`, the address normalised by the engine's `normaliseIp`); `pack-mix-*` combine an old-format opening
  (marker removed, the sender's spelling hashed, as the engine did before version 2) with a version-2 trap action,
  and `pack-v2-open-legacy-trap.json` the reverse. `pack-ipv6-respelled.json` is now built from old-format records.
- `trace/pack-source-key-*.json`, `trace/pack-fingerprint-v3.json`: a marker set to an unknown value BEFORE signing
  (so the signature holds and only the version check can catch it).
- `trace/ledger-v2-sealed.json` holds the pack's seal (payload from the engine's `sealPayloadOf`);
  `ledger-v2-compacted-seal.json` is the same ledger with every record through the seal compacted (payload removed,
  digest kept), and `ledger-v2-compacted-other-seal.json` a compacted seal whose payload names another author.
- `ledger/empty-anchored.json`: no records and a checkpoint signed over seq 0.
- `pg-host-inet-17.txt`: `input|host(input::inet)` rows recorded from PostgreSQL 17 (copied from the engine's tests).
