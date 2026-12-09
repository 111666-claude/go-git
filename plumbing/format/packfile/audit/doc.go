// Package audit delivers bounded, resumable, complete verification of Git
// object stores and packfiles.
//
// The package is the answer to the failure mode where object traversal only
// fetches objects one by one: a single [Pack] run verifies, in one
// bounded streaming pass,
//
//   - the pack trailer checksum (the whole-pack SHA-1/SHA-256),
//   - the index checksum and the index/offset/CRC tables,
//   - every pack entry's header, declared payload size and raw-entry CRC32,
//   - every object's identity: the object ID recomputed from the canonical
//     (delta-resolved) content and compared with the ID recorded in the idx,
//   - delta chains: cycle detection, depth bound and per-object chain depth
//     and immediate base, matching the columns printed by
//     `git verify-pack -v`,
//   - duplicate object identities and the first corruption location,
//     expressed as a stable, machine-readable [Issue].
//
// Work is split into fixed, stable batches. Each finished batch is appended
// as one JSON Lines file under the state directory and a checkpoint is
// atomically advanced. Cancellation (or a process interruption) leaves every
// committed batch intact; [Resume] (or a second [Pack] call pointing at
// the same [WithStateDir]) continues at the first uncommitted ordinal.
//
// Auditing a pack does not retain object contents: entries are streamed with
// fixed-size buffers, chain resolution keeps only a byte-bounded content
// cache and the index is reduced to compact columnar arrays. Memory use is
// therefore independent of the pack size apart from the O(number of entries)
// compact plan and duplicate map.
//
// # Typical use
//
//	report, err := audit.Pack(ctx, "/path/to/pack-<sha>.pack",
//	    audit.WithStateDir("/var/tmp/audit-pack"),
//	    audit.WithBatchSize(256),
//	)
//	if err != nil {
//	    log.Fatal(err) // setup failure, checkpoint mismatch or cancellation
//	}
//	for _, iss := range report.Pack.Issues {
//	    log.Printf("%s at offset %d: %s", iss.Code, iss.Offset, iss.Message)
//	}
//
// The complete per-object records live in the batch JSONL files named by
// [PackReport.Batches]; [ReadRecords] iterates them. The `git-object-audit`
// command under `cmd/git-object-audit` exposes the same functionality on the
// command line and writes `report.json` plus the batch files.
package audit
