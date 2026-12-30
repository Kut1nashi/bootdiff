package diff

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kut1nashi/bootdiff/internal/model"
)

func TestSnapshotJSONRoundTripAndDiff(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	before := &model.Snapshot{
		SchemaVersion: 1,
		ToolVersion:   "0.1.0",
		Hostname:      "WORKSTATION",
		Label:         "before",
		CapturedAt:    now,
		Categories:    []string{"run", "services"},
		Hashed:        true,
		Entries: []model.Entry{
			{
				Category:     "run",
				Location:     `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
				Name:         "Unchanged",
				Command:      `C:\App\stable.exe`,
				Enabled:      true,
				TargetPath:   `C:\App\stable.exe`,
				TargetExists: true,
				TargetSHA256: "aaaa1111",
			},
			{
				Category:     "run",
				Location:     `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
				Name:         "Removed",
				Command:      `C:\App\old.exe`,
				Enabled:      true,
				TargetPath:   `C:\App\old.exe`,
				TargetExists: true,
				TargetSHA256: "bbbb2222",
			},
			{
				Category:     "services",
				Location:     `HKLM\SYSTEM\CurrentControlSet\Services`,
				Name:         "TamperedSvc",
				Command:      `C:\App\svc.exe`,
				Enabled:      true,
				TargetPath:   `C:\App\svc.exe`,
				TargetExists: true,
				TargetSHA256: "cccc3333",
			},
		},
	}

	tmpFile := filepath.Join(t.TempDir(), "before.json")
	if err := model.SaveSnapshot(tmpFile, before); err != nil {
		t.Fatalf("SaveSnapshot failed: %v", err)
	}
	loaded, err := model.LoadSnapshot(tmpFile)
	if err != nil {
		t.Fatalf("LoadSnapshot failed: %v", err)
	}

	after := &model.Snapshot{
		SchemaVersion: 1,
		ToolVersion:   "0.1.0",
		Hostname:      "WORKSTATION",
		Label:         "after",
		CapturedAt:    now.Add(5 * time.Minute),
		Categories:    []string{"run", "services"},
		Hashed:        true,
		Entries: []model.Entry{
			{
				Category:     "run",
				Location:     `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
				Name:         "Unchanged",
				Command:      `C:\App\stable.exe`,
				Enabled:      true,
				TargetPath:   `C:\App\stable.exe`,
				TargetExists: true,
				TargetSHA256: "aaaa1111",
			},
			{
				Category:     "services",
				Location:     `HKLM\SYSTEM\CurrentControlSet\Services`,
				Name:         "TamperedSvc",
				Command:      `C:\App\svc.exe`, // Same command, different SHA-256!
				Enabled:      true,
				TargetPath:   `C:\App\svc.exe`,
				TargetExists: true,
				TargetSHA256: "deadbeef",
			},
			{
				Category:     "ifeo",
				Location:     `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe`,
				Name:         "notepad.exe",
				Command:      `C:\Users\Public\evil.exe`,
				Enabled:      true,
				TargetPath:   `C:\Users\Public\evil.exe`,
				TargetExists: true,
				TargetSHA256: "9999ffff",
				Risks: []model.RiskFinding{
					{RuleID: "IFEO_DEBUGGER", Severity: model.SeverityHigh, Message: "hijack"},
				},
			},
		},
	}

	rep := Compare(loaded, after)
	if rep.Summary.Added != 1 || rep.Summary.Removed != 1 || rep.Summary.Modified != 1 || rep.Summary.Total != 3 {
		t.Fatalf("unexpected summary: %+v", rep.Summary)
	}
	if !HasHighRisk(rep) {
		t.Fatalf("expected HasHighRisk to be true")
	}

	var sawSHA bool
	for _, item := range rep.Items {
		if item.Type == model.ChangeModified && item.After != nil && item.After.Name == "TamperedSvc" {
			for _, ch := range item.Changes {
				if ch.Field == "TargetSHA256" && ch.Before == "cccc3333" && ch.After == "deadbeef" {
					sawSHA = true
				}
			}
		}
	}
	if !sawSHA {
		t.Fatalf("expected TargetSHA256 change for TamperedSvc, got %+v", rep.Items)
	}
}

func TestComparePropagatesIncompleteWarnings(t *testing.T) {
	before := &model.Snapshot{
		Warnings: []string{"services: failed to read 2 subkey(s)/value(s) (first: ProtectedSvc (winerr 5))"},
		Entries: []model.Entry{
			{Category: "services", Location: `HKLM\SYSTEM\CurrentControlSet\Services`, Name: "SvcA", Command: `C:\a.exe`, Enabled: true},
		},
	}
	after := &model.Snapshot{
		Warnings: []string{"tasks: skipped 1 malformed CSV row(s)"},
		Entries:  []model.Entry{},
	}

	rep := Compare(before, after)
	if len(rep.IncompleteCategories) != 2 || rep.IncompleteCategories[0] != "services" || rep.IncompleteCategories[1] != "tasks" {
		t.Fatalf("unexpected IncompleteCategories: %+v", rep.IncompleteCategories)
	}
	joined := strings.Join(rep.Warnings, "\n")
	if !strings.Contains(joined, "before snapshot warning: services:") {
		t.Fatalf("expected before services warning in report warnings, got %+v", rep.Warnings)
	}
	if !strings.Contains(joined, "after snapshot warning: tasks:") {
		t.Fatalf("expected after tasks warning in report warnings, got %+v", rep.Warnings)
	}
	if !strings.Contains(joined, "REMOVED/ADDED changes in these categories may be unverified") {
		t.Fatalf("expected incomplete category disclaimer in report warnings, got %+v", rep.Warnings)
	}
}
