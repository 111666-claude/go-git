# `plumbing/format/packfile/audit`

Bounded, resumable, complete verification of Git object stores and packfiles.

The package audits a pack the way `git verify-pack -v` and `git fsck` do, but
as a single streaming, batch-oriented, checkpointed operation: it verifies
the pack trailer checksum and the idx tables, recomputes every object identity
(including delta-chain resolution), reports chain depth and the first
located corruption, and persists stable batch results so an interrupted run
can resume without redoing committed work.

## Library

```go
import "github.com/go-git/go-git/v6/plumbing/format/packfile/audit"

// Audit one pack; the sibling .idx is discovered automatically.
report, err := audit.Pack(ctx, "/path/to/pack-<sha>.pack",
    audit.WithStateDir("/var/tmp/audit-pack"), // enables batches + resume
    audit.WithBatchSize(256),
    audit.WithMaxDeltaDepth(64),
)
if err != nil {
    // Setup failure, checkpoint mismatch or context cancellation.
    return err
}
if report.HasErrors() {
    for _, is := range report.Pack.Issues {
        fmt.Printf("%s at offset %d: %s\n", is.Code, is.Offset, is.Message)
    }
}

// Continue a canceled/interrupted run from its checkpoint.
report, err = audit.Resume(ctx, "/var/tmp/audit-pack")

// Audit a whole repository: every objects/pack/pack-*.pack plus loose objects.
repoReport, err := audit.Repository(ctx, "/path/to/repo",
    audit.WithStateDir("/var/tmp/audit-repo"))
```

Object-level corruption is reported on the `Report` and in the batch records,
never as a Go error. Non-nil errors cover only audit-process failures
(`ErrPackNotFound`, `ErrCheckpointNotFound`, `ErrCheckpointMismatch`, invalid
options, a batch-handler error or cancellation).

### Report shape

- `Report` / `PackReport` hold aggregates: object count, valid/invalid and
  unique counts, resolved `TypeCounts` (`commit`/`tree`/`blob`/`tag`, matching
  the second column of `git verify-pack -v`), raw `DiskTypeCounts`, the
  `ChainDepthDistribution` (the `chain length = N: M objects` summary),
  `PackChecksum`, `IndexChecksumOK`, batch descriptors and the earliest
  `FirstIssue`.
- Each `ObjectRecord` (one JSON object per line in
  `<state-dir>/batches/batch-NNNNNN.jsonl`) carries ordinal, offset, content
  offset, raw entry span (`compressed_size`, the fourth `verify-pack` column),
  disk type and resolved type, header-declared size (`declared_size` — for
  deltas the instruction-stream length, exactly the third `verify-pack`
  column), canonical resolved `size`, raw-entry CRC32 vs the idx CRC,
  recomputed `oid` vs `expected_oid` with `oid_match`, immediate `base_oid`,
  `chain_depth` and the bounded `chain` walk, `status` and per-record
  `issues`.
- `Issue` is stable and machine-readable (`Code` constants such as
  `object_id_mismatch`, `object_truncated`, `pack_checksum_mismatch`,
  `index_checksum_mismatch`, `delta_chain_cycle`, `delta_chain_too_deep`,
  `duplicate_object`) with `Severity`, pack `Offset`/`Ordinal` and identifiers.
- `report.json` is the aggregate report; the JSONL batch files are the complete
  per-object report. `IterateRecords` / `ReadRecords` consume them.

### Bounds and resume

- Entries are streamed with fixed-size buffers; object contents are not kept
  per record. Delta bases are materialized through a byte-bounded LRU cache
  (`WithContentCacheBytes`, default 32 MiB, 256 entries); objects larger than
  4 MiB spill to `<state-dir>/cache`.
- The idx is reduced to compact columnar arrays (~36 bytes/entry for SHA-1)
  instead of pointer-heavy entry slices.
- Batches are fixed ordinal ranges. Each batch is written to a temp file,
  fsynced, atomically renamed and checksummed (SHA-256 in the checkpoint);
  `state.json` is then atomically advanced. A canceled or killed run leaves
  every committed batch intact; the next `Pack` call with the same
  `WithStateDir` (or `Resume`) replays committed aggregates and continues at
  the first uncommitted ordinal. Batch JSONL bytes are deterministic and
  identical between an uninterrupted run and a cancel/resume run.
- Delta walks have explicit cycle detection (a repeated base offset) and a
  configurable depth policy (`WithMaxDeltaDepth`, default 64, matching the
  go-git encoder cap); over-deep or cyclic chains are rejected as errors and
  the walk never loops.

## Command line

`cmd/git-object-audit` exposes the same engine:

```sh
go run ./cmd/git-object-audit --pack  pack-<sha>.pack --state-dir ./audit-state
go run ./cmd/git-object-audit --repo  /path/to/repo      --state-dir ./audit-state
```

Exit codes: `0` clean completion; `2` completed with corruption findings;
`1` usage/setup error; `130` canceled (progress retained). SIGINT/SIGTERM
cancel the context and persist the checkpoint.

`cmd/auditgen` is a test helper that generates deterministic valid packs of a
requested size (with mixed object sizes and OFS delta chains) for performance
and memory measurements.

## Verification

The package tests (`go test ./plumbing/format/packfile/audit/`) cover:

- exact field-by-field parity with `git verify-pack -v` on hand-built packs
  (every object type, OFS/REF chains), on shipped go-git-fixtures packs and,
  when present, on the checkout's own pack (32,668 objects, chains to depth
  40 — all OIDs/types/sizes/depths/bases match);
- truncation, wrong object ID (with and without a valid idx checksum),
  cyclic and over-deep delta chains, duplicate objects;
- cancellation after a committed batch, resume completion and byte-stable
  batch files versus a one-shot run;
- checkpoint mismatch and handler-error retention;
- repository mode with packs and loose objects.

The gated `TestAuditLargePackBudget` (set `AUDIT_LARGE_PACK_PATH`) enforces the
1 GiB / 20 s / memory budget against a generated pack. Measured on an
AMD Ryzen 7 9700X / WSL2 with Go 1.27: a 1 GiB pack with 174,259 small
objects audits in ~5 s with ~73 MiB peak RSS; a 1 GiB pack with 4,097 large
objects audits in ~2 s with ~79 MiB peak RSS.
