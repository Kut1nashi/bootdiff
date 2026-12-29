package main

import (
	"flag"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kut1nashi/bootdiff/internal/model"
)

func TestReorderFlags(t *testing.T) {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.Bool("live", false, "")
	fs.Bool("json", false, "")
	fs.String("label", "", "")

	got := reorderFlags([]string{"before.json", "--live", "--label", "nightly", "--json"}, fs)
	want := []string{"--live", "--label", "nightly", "--json", "before.json"}
	if len(got) != len(want) {
		t.Fatalf("len mismatch: got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("index %d: got %v want %v", i, got, want)
		}
	}
}

func TestDiffCommandFailOnDiff(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.json")
	afterPath := filepath.Join(dir, "after.json")

	base := &model.Snapshot{
		SchemaVersion: 1,
		CapturedAt:    time.Now().UTC(),
		Categories:    []string{"run"},
		Entries:       []model.Entry{},
	}
	after := &model.Snapshot{
		SchemaVersion: 1,
		CapturedAt:    time.Now().UTC(),
		Categories:    []string{"run"},
		Entries: []model.Entry{
			{Category: "run", Location: "HKCU", Name: "X", Command: `C:\x.exe`, Enabled: true},
		},
	}
	if err := model.SaveSnapshot(basePath, base); err != nil {
		t.Fatal(err)
	}
	if err := model.SaveSnapshot(afterPath, after); err != nil {
		t.Fatal(err)
	}

	if code := run([]string{"diff", basePath, afterPath, "--no-color", "--fail-on-diff"}); code != 1 {
		t.Fatalf("expected exit code 1 with --fail-on-diff, got %d", code)
	}
	if code := run([]string{"diff", basePath, basePath, "--no-color", "--fail-on-diff"}); code != 0 {
		t.Fatalf("expected exit code 0 with identical snapshots, got %d", code)
	}
}
