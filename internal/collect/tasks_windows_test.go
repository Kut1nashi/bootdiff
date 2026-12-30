//go:build windows

package collect

import (
	"strings"
	"testing"

	"github.com/Kut1nashi/bootdiff/internal/diff"
	"github.com/Kut1nashi/bootdiff/internal/model"
)

func TestParseSchtasksCSVMultiAction(t *testing.T) {
	csvBefore := strings.Join([]string{
		`"HostName","TaskName","Next Run Time","Status","Logon Mode","Last Run Time","Last Result","Author","Task To Run","Start In","Comment","Scheduled Task State"`,
		`"HOST","\MyCorp\Backup","N/A","Ready","Interactive","N/A","0","Admin","C:\Tools\b.exe --run","N/A","N/A","Enabled"`,
		`"HOST","\MyCorp\Backup","N/A","Ready","Interactive","N/A","0","Admin","C:\Tools\a.exe --pre","N/A","N/A","Enabled"`,
	}, "\n")

	csvReordered := strings.Join([]string{
		`"HostName","TaskName","Next Run Time","Status","Logon Mode","Last Run Time","Last Result","Author","Task To Run","Start In","Comment","Scheduled Task State"`,
		`"HOST","\MyCorp\Backup","N/A","Ready","Interactive","N/A","0","Admin","C:\Tools\a.exe --pre","N/A","N/A","Enabled"`,
		`"HOST","\MyCorp\Backup","N/A","Ready","Interactive","N/A","0","Admin","C:\Tools\b.exe --run","N/A","N/A","Enabled"`,
	}, "\n")

	csvFirstChanged := strings.Join([]string{
		`"HostName","TaskName","Next Run Time","Status","Logon Mode","Last Run Time","Last Result","Author","Task To Run","Start In","Comment","Scheduled Task State"`,
		`"HOST","\MyCorp\Backup","N/A","Ready","Interactive","N/A","0","Admin","C:\Tools\a_evil.exe --pre","N/A","N/A","Enabled"`,
		`"HOST","\MyCorp\Backup","N/A","Ready","Interactive","N/A","0","Admin","C:\Tools\b.exe --run","N/A","N/A","Enabled"`,
	}, "\n")

	csvAdded := strings.Join([]string{
		`"HostName","TaskName","Next Run Time","Status","Logon Mode","Last Run Time","Last Result","Author","Task To Run","Start In","Comment","Scheduled Task State"`,
		`"HOST","\MyCorp\Backup","N/A","Ready","Interactive","N/A","0","Admin","C:\Tools\a.exe --pre","N/A","N/A","Enabled"`,
		`"HOST","\MyCorp\Backup","N/A","Ready","Interactive","N/A","0","Admin","C:\Tools\b.exe --run","N/A","N/A","Enabled"`,
		`"HOST","\MyCorp\Backup","N/A","Ready","Interactive","N/A","0","Admin","C:\Tools\c.exe --post","N/A","N/A","Enabled"`,
	}, "\n")

	before, warns := parseSchtasksCSV(csvBefore, false)
	if len(warns) != 0 {
		t.Fatalf("unexpected warnings: %v", warns)
	}
	if len(before) != 1 {
		t.Fatalf("expected 1 canonical entry for multi-action task, got %d: %+v", len(before), before)
	}
	wantBefore := `C:\Tools\a.exe --pre ; C:\Tools\b.exe --run`
	if before[0].Command != wantBefore {
		t.Fatalf("Command = %q, want %q", before[0].Command, wantBefore)
	}

	reordered, warns := parseSchtasksCSV(csvReordered, false)
	if len(warns) != 0 {
		t.Fatalf("unexpected warnings: %v", warns)
	}
	repSame := diff.Compare(&model.Snapshot{Entries: before}, &model.Snapshot{Entries: reordered})
	if repSame.Summary.Total != 0 {
		t.Fatalf("expected normalized order to produce 0 diff, got %+v", repSame)
	}

	firstChanged, warns := parseSchtasksCSV(csvFirstChanged, false)
	if len(warns) != 0 {
		t.Fatalf("unexpected warnings: %v", warns)
	}
	repMod := diff.Compare(&model.Snapshot{Entries: before}, &model.Snapshot{Entries: firstChanged})
	if repMod.Summary.Modified != 1 || repMod.Summary.Total != 1 {
		t.Fatalf("expected 1 MODIFIED when first action changes, got %+v", repMod)
	}

	added, warns := parseSchtasksCSV(csvAdded, false)
	if len(warns) != 0 {
		t.Fatalf("unexpected warnings: %v", warns)
	}
	repAdd := diff.Compare(&model.Snapshot{Entries: before}, &model.Snapshot{Entries: added})
	if repAdd.Summary.Modified != 1 || repAdd.Summary.Total != 1 {
		t.Fatalf("expected 1 MODIFIED when action added, got %+v", repAdd)
	}
}

func TestParseSchtasksCSVStatesAndMalformedRows(t *testing.T) {
	t.Run("mixed states and malformed row warning", func(t *testing.T) {
		csvText := strings.Join([]string{
			`"HostName","TaskName","Next Run Time","Status","Logon Mode","Last Run Time","Last Result","Author","Task To Run","Start In","Comment","Scheduled Task State"`,
			`"HOST","\EnReady","N/A","Ready","Interactive","N/A","0","Admin","C:\a.exe","N/A","N/A","Ready"`,
			`"HOST","\ZhEnabled","N/A","Ready","Interactive","N/A","0","Admin","C:\b.exe","N/A","N/A","已启用"`,
			`"HOST","\EnDisabled","N/A","Disabled","Interactive","N/A","0","Admin","C:\c.exe","N/A","N/A","Disabled"`,
			`"HOST","\ZhDisabled","N/A","Disabled","Interactive","N/A","0","Admin","C:\d.exe","N/A","N/A","已禁用"`,
			`"HOST","\UnknownState","N/A","?","Interactive","N/A","0","Admin","C:\e.exe","N/A","N/A","Desconocido"`,
			`"BROKEN_SHORT_ROW"`,
		}, "\n")

		entries, warns := parseSchtasksCSV(csvText, false)
		byName := make(map[string]model.Entry, len(entries))
		for _, e := range entries {
			byName[e.Name] = e
		}
		if len(entries) != 3 {
			t.Fatalf("expected 3 entries (EnReady, ZhEnabled, UnknownState), got %d: %+v", len(entries), entries)
		}
		if !byName["EnReady"].Enabled {
			t.Fatalf("expected EnReady to be enabled")
		}
		if !byName["ZhEnabled"].Enabled {
			t.Fatalf("expected ZhEnabled to be enabled")
		}
		if byName["UnknownState"].Enabled {
			t.Fatalf("expected UnknownState NOT to be marked confirmed enabled")
		}

		joined := strings.Join(warns, "\n")
		if !strings.Contains(joined, "skipped 1 malformed CSV row") {
			t.Fatalf("expected malformed row warning, got %v", warns)
		}
		if !strings.Contains(joined, "unrecognized task state") {
			t.Fatalf("expected unrecognized state warning, got %v", warns)
		}
	})

	t.Run("missing state column warns", func(t *testing.T) {
		csvText := strings.Join([]string{
			`"TaskName","Task To Run"`,
			`"\NoStateCol","C:\x.exe"`,
		}, "\n")

		entries, warns := parseSchtasksCSV(csvText, false)
		if len(entries) != 1 {
			t.Fatalf("expected 1 entry, got %d", len(entries))
		}
		if entries[0].Enabled {
			t.Fatalf("expected entry without state column NOT to be marked confirmed enabled")
		}
		joined := strings.Join(warns, "\n")
		if !strings.Contains(joined, "state column not found") {
			t.Fatalf("expected missing state column warning, got %v", warns)
		}
	})
}
