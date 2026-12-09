// Command git-object-audit verifies Git object stores and packfiles with
// bounded memory and resumable batches.
//
// Examples:
//
//	# Audit a pack, auto-discovering its .idx, with checkpoints in ./audit-state
//	git-object-audit --pack /path/to/pack-<sha>.pack --state-dir ./audit-state
//
//	# Audit a whole repository (all packs plus loose objects)
//	git-object-audit --repo /path/to/repo --state-dir ./audit-state
//
// Interrupt with Ctrl-C: committed batches and the checkpoint are retained;
// re-running the same command resumes from the first uncommitted batch.
//
// Exit codes: 0 = audit completed with no error findings; 2 = audit completed
// but the report contains corruption; 1 = usage or setup error; 130 =
// canceled (progress retained).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"

	"github.com/go-git/go-git/v6/plumbing/format/packfile/audit"
)

func main() {
	os.Exit(run())
}

func run() int {
	packPath := flag.String("pack", "", "path to a pack .pack file (its .idx is discovered next to it)")
	repoDir := flag.String("repo", "", "Git repository directory (a worktree root or a .git directory)")
	stateDir := flag.String("state-dir", "", "directory for state.json and batch JSONL files; enables resume")
	indexPath := flag.String("index", "", "force the idx file path")
	batchSize := flag.Int("batch-size", audit.DefaultBatchSize, "entries per committed batch")
	maxDepth := flag.Int("max-depth", audit.DefaultMaxDeltaDepth, "maximum accepted delta chain depth")
	objectFormat := flag.String("object-format", "", "object hash format: sha1 or sha256 (auto-detected)")
	jsonPath := flag.String("json", "", "write the full report JSON to this path (also written to <state-dir>/report.json)")
	fresh := flag.Bool("fresh", false, "remove the state directory before running (ignore prior progress)")
	flag.Parse()

	if *fresh && *stateDir != "" {
		if err := os.RemoveAll(*stateDir); err != nil {
			fmt.Fprintf(os.Stderr, "git-object-audit: remove state dir: %v\n", err)
			return 1
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	opts := make([]audit.Option, 0, 6)
	if *batchSize != audit.DefaultBatchSize {
		opts = append(opts, audit.WithBatchSize(*batchSize))
	}
	if *maxDepth != audit.DefaultMaxDeltaDepth {
		opts = append(opts, audit.WithMaxDeltaDepth(*maxDepth))
	}
	if *stateDir != "" {
		opts = append(opts, audit.WithStateDir(*stateDir))
	}
	if *indexPath != "" {
		opts = append(opts, audit.WithIndexPath(*indexPath))
	}
	if *objectFormat != "" {
		opts = append(opts, audit.WithObjectFormat(*objectFormat))
	}

	var report *audit.Report
	var err error
	switch {
	case *repoDir != "":
		report, err = audit.Repository(ctx, *repoDir, opts...)
	case *packPath != "":
		report, err = audit.Pack(ctx, *packPath, opts...)
	default:
		// Default to auditing the current directory as a repository.
		report, err = audit.Repository(ctx, ".", opts...)
	}

	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			fmt.Fprintf(os.Stderr, "git-object-audit: canceled; committed batches are retained in %q\n", *stateDir)
			if report != nil {
				printSummary(report)
			}
			return 130
		}
		fmt.Fprintf(os.Stderr, "git-object-audit: %v\n", err)
		return 1
	}

	if *jsonPath != "" && report != nil {
		data, mErr := json.MarshalIndent(report, "", "  ")
		if mErr != nil {
			fmt.Fprintf(os.Stderr, "git-object-audit: encode report: %v\n", mErr)
			return 1
		}
		if wErr := os.WriteFile(*jsonPath, data, 0o644); wErr != nil {
			fmt.Fprintf(os.Stderr, "git-object-audit: write %s: %v\n", *jsonPath, wErr)
			return 1
		}
	}

	printSummary(report)
	if report.HasErrors() {
		return 2
	}
	return 0
}

func printSummary(r *audit.Report) {
	if r == nil {
		return
	}
	fmt.Printf("Audit report: %s (schema v%d)\n", r.Kind, r.SchemaVersion)
	fmt.Printf("Target: %s\n", r.Target)
	if r.StateDir != "" {
		fmt.Printf("State:  %s\n", r.StateDir)
	}
	if r.Canceled {
		fmt.Println("Status: CANCELED (completed batches retained)")
	} else if r.Completed {
		fmt.Println("Status: completed")
	}
	fmt.Printf("Objects: %d total, %d valid, %d invalid, %d unique\n",
		r.Summary.ObjectCount, r.Summary.ValidCount, r.Summary.InvalidCount, r.Summary.UniqueCount)
	fmt.Printf("Issues: %d errors, %d warnings; max chain depth %d; audited %d bytes in %d ms\n",
		r.Summary.ErrorCount, r.Summary.WarningCount, r.Summary.ChainDepthMax,
		r.Summary.BytesAudited, r.Summary.DurationMS)

	printPack := func(pr *audit.PackReport) {
		fmt.Printf("\nPack %s\n", pr.Path)
		if pr.Size > 0 {
			fmt.Printf("  size=%d header_count=%d index_count=%d batches=%d\n",
				pr.Size, pr.HeaderCount, pr.IndexCount, len(pr.Batches))
		}
		if pr.PackChecksum != nil {
			fmt.Printf("  pack checksum %s: %s\n", pr.PackChecksum.Algorithm, checkOK(pr.PackChecksum.OK))
			if !pr.PackChecksum.OK {
				fmt.Printf("    computed=%s\n    trailer =%s\n", pr.PackChecksum.Actual, pr.PackChecksum.Expected)
			}
		}
		if pr.IndexChecksumOK != nil {
			fmt.Printf("  index checksum: %s\n", checkOK(*pr.IndexChecksumOK))
		}
		printTypeCounts("  types", pr.TypeCounts)
		printTypeCounts("  disk types", pr.DiskTypeCounts)
		if len(pr.ChainDepthDistribution) > 0 {
			depths := make([]int, 0, len(pr.ChainDepthDistribution))
			for d := range pr.ChainDepthDistribution {
				depths = append(depths, d)
			}
			sort.Ints(depths)
			limit := min(len(depths), 12)
			for _, d := range depths[:limit] {
				fmt.Printf("  chain length = %d: %d objects\n", d, pr.ChainDepthDistribution[d])
			}
			if len(depths) > limit {
				fmt.Printf("  ... (%d more chain lengths)\n", len(depths)-limit)
			}
		}
		if pr.FirstIssue != nil {
			fmt.Printf("  first issue: [%s] %s\n", pr.FirstIssue.Code, pr.FirstIssue.Message)
		}
	}
	if r.Pack != nil {
		printPack(r.Pack)
	}
	for _, pr := range r.Packs {
		printPack(pr)
	}
	if r.Loose != nil {
		l := r.Loose
		fmt.Printf("\nLoose objects under %s: %d (%d invalid), batches=%d\n",
			l.Root, l.ObjectCount, l.InvalidCount, len(l.Batches))
		printTypeCounts("  types", l.TypeCounts)
		if l.FirstIssue != nil {
			fmt.Printf("  first issue: [%s] %s\n", l.FirstIssue.Code, l.FirstIssue.Message)
		}
	}
	if r.FirstError != nil {
		fmt.Printf("\nFirst error: [%s] at offset %d ordinal %d: %s\n",
			r.FirstError.Code, r.FirstError.Offset, r.FirstError.Ordinal, r.FirstError.Message)
	}
}

func checkOK(ok bool) string {
	if ok {
		return "OK"
	}
	return "MISMATCH"
}

func printTypeCounts(label string, counts map[string]int) {
	if len(counts) == 0 {
		return
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, counts[k]))
	}
	fmt.Printf("%s: %s\n", label, strings.Join(parts, ", "))
}
