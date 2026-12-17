# Xtarwall record verifier

Check an Xtarwall signed record yourself, offline, without trusting Xtarwall or the org that runs it. One file,
`xtarwall-verify.mjs`: Node 18 or later, `node:crypto` only, no dependencies, no network. Apache-2.0.

It checks two kinds of file:

- **A ledger export.** Xtarwall writes everything it does for an org into a hash-chained ledger, and signs each record
  with Ed25519. The XWatch MCP server writes the same kind of record locally (`DH_MCP_LEDGER_DIR`).
- **An evidence trace pack.** This is the file handed over after an attack, for a takedown or abuse report. It is a
  chain of signed entries of its own and carries the ledger records that sealed the incident.

```bash
# ledger: the export, the org's PUBLIC key, and (to rule out a shortened chain) the org's published checkpoints
node verify/xtarwall-verify.mjs org-export.json --pubkey org.pub.pem --checkpoint org.checkpoints.jsonl
# an org that rotated its key: its key list plus the engine's ledger ROOT public key, pinned out of band
node verify/xtarwall-verify.mjs org-export.json --pubkey org-keys.json --root ledger-root.pub.pem

# trace pack: a pack.json, or a folder holding one; --export also proves the pack is sealed in the org's ledger
node verify/xtarwall-verify.mjs trace pack.json --pubkey org.pub.pem [--export org-export.json]
```

Add `--json` for machine output. Exit codes:

| Code | Meaning |
|---|---|
| `0` | PASS |
| `1` | FAIL. The first broken record or entry is named, with the reason. A pack checked without `--pubkey` also exits 1 and is marked INTACT ONLY. |
| `2` | Usage error or unreadable input. This includes a private key passed as `--pubkey`, and a key list whose root endorsements or ring head do not verify. |

`--export <file>` (as in `xtarwall-verify.mjs --export org-export.json --pubkey …`) is the same as giving the export file as the first argument.

You can also use it as a library: `import { verifyLedger, verifyTracePack, loadOrgKey } from "./xtarwall-verify.mjs"`.

## What a PASS proves

**Ledger**
- Every record links to the one before it, from seq 1 with no gaps, and every hash recomputes. Removing, inserting,
  reordering or editing any record fails the check.
- Every signature verifies under the key you supplied, so the holder of that key wrote this chain.
- Every record belongs to the org named in the export.
- Some old records may have had their payload removed by retention ("compacted"). Their metadata and the digest of
  the removed payload are still checked, and the result counts them separately.
- Checkpoints, when given:
  - each one is signed, and the checkpoint log is numbered and linked in order;
  - the chain reaches every checkpoint's head.
  A chain that has lost its newest records, or was rewritten after a checkpoint, therefore fails.
- Rotated keys: every key in the list is endorsed by the root key, and the list is exactly the ring the root signed
  (no key dropped, added or reordered). Each key verifies only the range of seqs it was endorsed for.

**Trace pack**
- The entry chain holds: every entry links, every hash recomputes, and every signature verifies under the org's key.
  Pack signatures are domain-separated from ledger signatures, so a pack entry is never accepted as a ledger record,
  and a ledger record is never accepted as a pack entry.
- Nothing is missing or extra:
  - the first entry is the only header, and the last is the only close;
  - the close entry's count equals the number of entries;
  - the pack's `head` is its last entry.
- Chain-of-custody fields are present and signed:
  - the header names who made the pack (`by`), when (`generatedAt`) and its scope;
  - the context entry names who supplied it (`suppliedBy`);
  - there is exactly one incident entry and exactly one ledger-head entry.
- The ledger records embedded in the pack verify one by one. The incident's record is its `defend.incident_opened`
  event, and the incident's source address hashes to the source key that was sealed when the attack arrived.
- With `--export`, the org's ledger verifies, contains a `defend.trace_packed` record holding this pack's sha256 and
  head, and contains the ledger head the pack names.
- **A note on file formats:** a pack is one signed JSON file, not a zip and not a file manifest. Each entry's digest
  and signature play the role a manifest would. Unsigned files next to the pack in a folder are listed, and so are
  unsigned top-level fields. They are never trusted.

## What it does not prove

- **Where the key came from.** Get the org's public key, or the root key for a key list, from a source you trust, and
  never from the file you are checking. An export or pack can carry a key, and this tool ignores it, except that a
  pack checked without `--pubkey` uses its own key and reports INTACT ONLY, never PASS.
- **That nothing was cut from the end, unless you give a checkpoint.** A chain with its newest records removed still
  links, so without a checkpoint the result says "NOT anchored".
- **That the content is true.** A PASS shows the record was signed by the key holder and not changed afterwards. It
  does not show that what the record says happened.
- **What compacted records said.** Their payloads are gone for good. Only their digests remain.
- **Public timestamps.** The engine can stamp checkpoints with OpenTimestamps, and this tool does not check those
  proofs yet.

## Threat model

1. The adversary may control the file and its storage, including Xtarwall's operator or the org's own database.
2. Anyone without the org's private key cannot change, add, remove or reorder a record or entry without failing the check.
3. Someone holding the private key can sign a different history. Only checkpoints published earlier, somewhere they
   cannot rewrite, expose that fork.
4. A key list from the org's database is not trusted on its own. The pinned root key must endorse every key in it
   and sign the current ring.
5. Pack and ledger signatures are domain-separated, so one kind can never be replayed as the other.
6. The tool runs offline, reads only the files you name, and has no dependencies to compromise.

## Formats

All hashes are sha256 and all signatures are Ed25519. Hashes, digests and signatures are hex. `canonical(x)` is JSON
with object keys sorted at every level (arrays keep their order), and `‖` means concatenation.

- **Ledger record v2.** `payloadDigest = sha256(canonical(payload))` and
  `thisHash = sha256(prevHash bytes ‖ canonical({v:2, seq, orgId, runId, action, payloadDigest}))`. The signature is
  over the 32 raw `thisHash` bytes.
  - v1 records hash `canonical({seq, orgId, runId, action, payload})` instead.
  - A compacted v2 record keeps `payloadDigest` but has an empty payload.
  - `kid` (optional) names the signing key: the first 16 hex characters of sha256 over the key's SPKI DER.
- **Checkpoint.** `{type:"xtarwall.checkpoint", v:1, org, n, seq, headHash, count, at, kid, prev, reason, sig}`.
  - `sig` is over `"xtarwall-checkpoint-v1\n" ‖ canonical(every field except sig)`.
  - `prev` is the sha256 of the previous checkpoint's signed bytes, and `""` for checkpoint #1.
- **Key list.**
  - Each key's `endorsement` signs
    `"xtarwall-ledger-key-endorse-v1" ‖ 0 ‖ org ‖ 0 ‖ kid ‖ 0 ‖ SPKI hex ‖ 0 ‖ prevKid|"" ‖ 0 ‖ firstSeq`.
  - The newest key's `ringHead` signs
    `"xtarwall-ledger-ring-head-v1" ‖ 0 ‖ org ‖ 0 ‖ active kid ‖ 0 ‖ key count ‖ 0 ‖ previous key's last seq|""`.
  - Both are signed with the root key, and `org` is lower-cased.
- **Trace pack v2.** `{kind:"xtarwall.trace-pack", version:2, packId, orgId, incidentId, generatedAt, publicKeyPem, entries, head}`.
  - Entry `i`: `ctx:"xtarwall-evidence-pack-v1"`, `hashVersion:3`, `seq:i`, `runId:null`, an action starting with
    `xtarwall.pack.v1.`, and `payload.packId`.
  - `thisHash = sha256(prevHash bytes ‖ canonical({ctx, v:3, seq, orgId, runId:null, action, payloadDigest}))`.
  - The signature is over `utf8(ctx) ‖ 0x00 ‖ thisHash bytes`.
  - The pack's sha256, which the ledger seals, is `sha256(canonical(pack))`.

## Not covered yet

- XWatch's `xtarwall.evidence-pack` v1, a different format from the trace pack.
- OpenTimestamps proofs (see above).
- Trace pack format 1, which the engine itself no longer accepts.
- `--export` on a ledger where retention compacted the `defend.trace_packed` record: the seal's payload is gone, so the pack is reported as not sealed.

## Tests

Run `npm run test:verify`, which is `node --test verify/test/verify.test.mjs`.

The fixtures were made with Xtarwall's real signers, using fresh throwaway keys: see `test/fixtures/README.md`. On
the same fixtures, this verifier gives the same pass or fail as Xtarwall's own in-house verifiers in 39 of 40
comparable cases. The one difference is XWatch's local record (`chain` rather than `events`), which the engine's
export tool does not read.
