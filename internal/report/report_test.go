package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Kut1nashi/bootdiff/internal/model"
)

func TestRenderScanFormats(t *testing.T) {
	snap := &model.Snapshot{
		SchemaVersion: 1,
		ToolVersion:   "0.1.0",
		Hostname:      "TESTHOST",
		CapturedAt:    time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC),
		Categories:    []string{"run"},
		Hashed:        true,
		Entries: []model.Entry{
			{
				Category:     "run",
				Location:     `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
				Name:         "Demo",
				Command:      `C:\Users\Public\demo.exe`,
				TargetPath:   `C:\Users\Public\demo.exe`,
				TargetExists: true,
				TargetSHA256: "0123456789abcdef0123456789abcdef",
				Risks: []model.RiskFinding{
					{RuleID: "TEMP_OR_PUBLIC_EXEC", Severity: model.SeverityHigh, Message: "public dir"},
				},
			},
		},
	}

	// Terminal plain
	var termBuf bytes.Buffer
	if err := RenderScan(&termBuf, snap, Options{Format: FormatTerminal, NoColor: true}); err != nil {
		t.Fatal(err)
	}
	termOut := termBuf.String()
	if !strings.Contains(termOut, "TEMP_OR_PUBLIC_EXEC") || strings.Contains(termOut, "\x1b[") {
		t.Fatalf("unexpected terminal output: %q", termOut)
	}

	// Markdown
	var mdBuf bytes.Buffer
	if err := RenderScan(&mdBuf, snap, Options{Format: FormatMarkdown}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mdBuf.String(), "| HIGH | run | Demo |") {
		t.Fatalf("unexpected markdown output: %q", mdBuf.String())
	}

	// JSON
	var jsonBuf bytes.Buffer
	if err := RenderScan(&jsonBuf, snap, Options{Format: FormatJSON}); err != nil {
		t.Fatal(err)
	}
	var decoded model.Snapshot
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid json output: %v", err)
	}
	if len(decoded.Entries) != 1 || decoded.Entries[0].Name != "Demo" {
		t.Fatalf("unexpected decoded snapshot: %+v", decoded)
	}
}

func TestRenderDiffFormats(t *testing.T) {
	dr := &model.DiffReport{
		BeforeLabel: "base",
		BeforeTime:  time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC),
		AfterLabel:  "live",
		AfterTime:   time.Date(2026, 12, 29, 10, 5, 0, 0, time.UTC),
		Summary:     model.DiffSummary{Added: 1, Total: 1},
		Items: []model.DiffItem{
			{
				Type: model.ChangeAdded,
				Key:  "run|hkcu|newapp",
				After: &model.Entry{
					Category: "run",
					Location: "HKCU",
					Name:     "NewApp",
					Command:  `C:\App\new.exe`,
				},
			},
		},
	}

	var mdBuf bytes.Buffer
	if err := RenderDiff(&mdBuf, dr, Options{Format: FormatMarkdown}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mdBuf.String(), "| ADDED | run | NewApp |") {
		t.Fatalf("unexpected diff markdown: %q", mdBuf.String())
	}

	var termBuf bytes.Buffer
	if err := RenderDiff(&termBuf, dr, Options{Format: FormatTerminal, NoColor: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(termBuf.String(), "[+ADDED] [run] NewApp") {
		t.Fatalf("unexpected diff terminal: %q", termBuf.String())
	}
}
