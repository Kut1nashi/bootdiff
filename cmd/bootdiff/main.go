package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Kut1nashi/bootdiff/internal/analyze"
	"github.com/Kut1nashi/bootdiff/internal/collect"
	"github.com/Kut1nashi/bootdiff/internal/diff"
	"github.com/Kut1nashi/bootdiff/internal/model"
	"github.com/Kut1nashi/bootdiff/internal/report"
)

var version = "0.1.0"

const schemaVersion = 1

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 1
	}

	sub := strings.ToLower(args[0])
	rest := args[1:]

	switch sub {
	case "scan":
		return runScan(rest)
	case "snapshot":
		return runSnapshot(rest)
	case "diff":
		return runDiff(rest)
	case "version", "-v", "--version":
		fmt.Printf("bootdiff %s\n", version)
		return 0
	case "help", "-h", "--help":
		printUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "error: unknown command %q\n\n", args[0])
		printUsage()
		return 1
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `bootdiff - Read-only Windows Persistence Baseline Snapshot, Diff & Risk Auditor

Usage:
  bootdiff scan [flags]
  bootdiff snapshot --out <file.json> [flags]
  bootdiff diff <before.json> [<after.json> | --live] [flags]
  bootdiff version

Commands:
  scan      Scan persistence surfaces and display entries with risk findings
  snapshot  Capture a baseline persistence snapshot to a JSON file
  diff      Compare two snapshots or compare a baseline against the live system
  version   Print version information

Run "bootdiff <command> --help" for command-specific flags.`)
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	category := fs.String("category", "", "comma-separated categories (run,winlogon,ifeo,startup,services,tasks,profiles)")
	riskOnly := fs.Bool("risk-only", false, "show only entries with risk findings")
	minRisk := fs.String("min-risk", "", "minimum risk severity to display (info|medium|high)")
	noHash := fs.Bool("no-hash", false, "skip SHA-256 hashing of target binaries")
	noTasks := fs.Bool("no-tasks", false, "skip scheduled tasks collection")
	includeMSTasks := fs.Bool("include-microsoft-tasks", false, `include \Microsoft\Windows\* scheduled tasks`)
	allServices := fs.Bool("all-services", false, "include auto-start kernel/FS drivers in addition to Win32 services")
	skipMS := fs.Bool("skip-microsoft", false, "skip auto-start services whose binary resides under SystemRoot")
	asJSON := fs.Bool("json", false, "output JSON")
	asMD := fs.Bool("markdown", false, "output Markdown")
	noColor := fs.Bool("no-color", false, "disable ANSI color codes")

	if err := fs.Parse(reorderFlags(args, fs)); err != nil {
		return 2
	}

	cats, err := collect.ParseCategories(*category)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	var minSev model.Severity
	if strings.TrimSpace(*minRisk) != "" {
		s, ok := model.ParseSeverity(*minRisk)
		if !ok {
			fmt.Fprintf(os.Stderr, "error: invalid --min-risk %q (expected info, medium, or high)\n", *minRisk)
			return 2
		}
		minSev = s
	}

	snap, err := captureSnapshot(collect.Options{
		Categories:            cats,
		NoTasks:               *noTasks,
		IncludeMicrosoftTasks: *includeMSTasks,
		AllServices:           *allServices,
		SkipMicrosoftServices: *skipMS,
	}, !*noHash, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if *riskOnly || minSev != "" {
		filtered := make([]model.Entry, 0)
		threshold := model.SeverityRank(minSev)
		if threshold == 0 {
			threshold = 1
		}
		for _, e := range snap.Entries {
			if model.SeverityRank(e.MaxSeverity()) >= threshold {
				filtered = append(filtered, e)
			}
		}
		snap.Entries = filtered
	}

	fmtOpt := report.FormatTerminal
	if *asJSON {
		fmtOpt = report.FormatJSON
	} else if *asMD {
		fmtOpt = report.FormatMarkdown
	}
	if err := report.RenderScan(os.Stdout, snap, report.Options{
		Format:  fmtOpt,
		NoColor: *noColor,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func runSnapshot(args []string) int {
	fs := flag.NewFlagSet("snapshot", flag.ContinueOnError)
	outPath := fs.String("out", "", "output snapshot JSON file path (required)")
	category := fs.String("category", "", "comma-separated categories (run,winlogon,ifeo,startup,services,tasks,profiles)")
	noHash := fs.Bool("no-hash", false, "skip SHA-256 hashing of target binaries")
	noTasks := fs.Bool("no-tasks", false, "skip scheduled tasks collection")
	includeMSTasks := fs.Bool("include-microsoft-tasks", false, `include \Microsoft\Windows\* scheduled tasks`)
	allServices := fs.Bool("all-services", false, "include auto-start kernel/FS drivers in addition to Win32 services")
	skipMS := fs.Bool("skip-microsoft", false, "skip auto-start services whose binary resides under SystemRoot")
	label := fs.String("label", "", "optional descriptive label for the snapshot")

	if err := fs.Parse(reorderFlags(args, fs)); err != nil {
		return 2
	}
	if strings.TrimSpace(*outPath) == "" {
		fmt.Fprintln(os.Stderr, "error: --out <file.json> is required")
		return 2
	}

	cats, err := collect.ParseCategories(*category)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	snap, err := captureSnapshot(collect.Options{
		Categories:            cats,
		NoTasks:               *noTasks,
		IncludeMicrosoftTasks: *includeMSTasks,
		AllServices:           *allServices,
		SkipMicrosoftServices: *skipMS,
	}, !*noHash, strings.TrimSpace(*label))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if err := model.SaveSnapshot(*outPath, snap); err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to save snapshot: %v\n", err)
		return 1
	}
	fmt.Fprintf(os.Stdout, "snapshot saved: %s (entries=%d, categories=%s, hashed=%v)\n",
		*outPath, len(snap.Entries), strings.Join(snap.Categories, ","), snap.Hashed)
	for _, w := range snap.Warnings {
		fmt.Fprintf(os.Stderr, "[WARN] %s\n", w)
	}
	return 0
}

func runDiff(args []string) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	live := fs.Bool("live", false, "compare baseline against current live system")
	noHash := fs.Bool("no-hash", false, "skip SHA-256 hashing during --live scan")
	noTasks := fs.Bool("no-tasks", false, "skip scheduled tasks during --live scan")
	includeMSTasks := fs.Bool("include-microsoft-tasks", false, `include \Microsoft\Windows\* tasks during --live scan`)
	allServices := fs.Bool("all-services", false, "include auto-start drivers during --live scan")
	skipMS := fs.Bool("skip-microsoft", false, "skip SystemRoot services during --live scan")
	asJSON := fs.Bool("json", false, "output JSON")
	asMD := fs.Bool("markdown", false, "output Markdown")
	noColor := fs.Bool("no-color", false, "disable ANSI color codes")
	failOnDiff := fs.Bool("fail-on-diff", false, "exit with code 1 if any change is detected")
	failOnHigh := fs.Bool("fail-on-high", false, "exit with code 2 if any added/modified entry has HIGH risk")

	if err := fs.Parse(reorderFlags(args, fs)); err != nil {
		return 2
	}

	pos := fs.Args()
	if len(pos) < 1 {
		fmt.Fprintln(os.Stderr, "error: usage: bootdiff diff <before.json> [<after.json> | --live]")
		return 2
	}
	before, err := model.LoadSnapshot(pos[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to load %s: %v\n", pos[0], err)
		return 1
	}

	var after *model.Snapshot
	if *live {
		if len(pos) > 1 {
			fmt.Fprintln(os.Stderr, "error: cannot pass both <after.json> and --live")
			return 2
		}
		cats := before.Categories
		if len(cats) == 0 {
			cats = collect.AllCategories
		}
		computeHash := before.Hashed
		if *noHash {
			computeHash = false
		}
		after, err = captureSnapshot(collect.Options{
			Categories:            cats,
			NoTasks:               *noTasks,
			IncludeMicrosoftTasks: *includeMSTasks,
			AllServices:           *allServices,
			SkipMicrosoftServices: *skipMS,
		}, computeHash, "live")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: live scan failed: %v\n", err)
			return 1
		}
		for _, w := range after.Warnings {
			fmt.Fprintf(os.Stderr, "[WARN] %s\n", w)
		}
	} else {
		if len(pos) < 2 {
			fmt.Fprintln(os.Stderr, "error: specify <after.json> or --live")
			return 2
		}
		after, err = model.LoadSnapshot(pos[1])
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: failed to load %s: %v\n", pos[1], err)
			return 1
		}
	}

	dr := diff.Compare(before, after)
	fmtOpt := report.FormatTerminal
	if *asJSON {
		fmtOpt = report.FormatJSON
	} else if *asMD {
		fmtOpt = report.FormatMarkdown
	}
	if err := report.RenderDiff(os.Stdout, dr, report.Options{
		Format:  fmtOpt,
		NoColor: *noColor,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if *failOnHigh && diff.HasHighRisk(dr) {
		return 2
	}
	if *failOnDiff && dr.Summary.Total > 0 {
		return 1
	}
	return 0
}

func captureSnapshot(opts collect.Options, computeHash bool, label string) (*model.Snapshot, error) {
	res, err := collect.Collect(opts)
	if err != nil {
		return nil, err
	}
	analyze.AnalyzeEntries(res.Entries, analyze.Options{
		ComputeHash: computeHash,
		ExpandEnv:   collect.ExpandEnv,
	})
	host, _ := os.Hostname()
	return &model.Snapshot{
		SchemaVersion: schemaVersion,
		ToolVersion:   version,
		Hostname:      host,
		Label:         label,
		CapturedAt:    time.Now().UTC(),
		Categories:    res.Categories,
		Hashed:        computeHash,
		Warnings:      res.Warnings,
		Entries:       res.Entries,
	}, nil
}

// reorderFlags moves known flag tokens (and their values) ahead of positional args
// so flags work identically whether passed before or after positional arguments.
func reorderFlags(args []string, fs *flag.FlagSet) []string {
	var flags []string
	var pos []string

	isBool := func(name string) bool {
		f := fs.Lookup(name)
		if f == nil {
			return false
		}
		bf, ok := f.Value.(interface{ IsBoolFlag() bool })
		return ok && bf.IsBoolFlag()
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			trimmed := strings.TrimLeft(a, "-")
			if !strings.Contains(trimmed, "=") && !isBool(trimmed) && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}
