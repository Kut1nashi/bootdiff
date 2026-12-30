package analyze

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kut1nashi/bootdiff/internal/model"
)

func TestResolveTargetPath(t *testing.T) {
	tempDir := t.TempDir()
	spacedDir := filepath.Join(tempDir, "My App Folder")
	if err := os.MkdirAll(spacedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	spacedExe := filepath.Join(spacedDir, "helper app.exe")
	if err := os.WriteFile(spacedExe, []byte("mz"), 0o644); err != nil {
		t.Fatal(err)
	}
	payloadDLL := filepath.Join(spacedDir, "payload.dll")
	if err := os.WriteFile(payloadDLL, []byte("dll"), 0o644); err != nil {
		t.Fatal(err)
	}
	scriptVBS := filepath.Join(spacedDir, "run.vbs")
	if err := os.WriteFile(scriptVBS, []byte("wscript"), 0o644); err != nil {
		t.Fatal(err)
	}
	scriptPS1Spaced := filepath.Join(spacedDir, "my report.ps1")
	if err := os.WriteFile(scriptPS1Spaced, []byte("Write-Host ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	scriptPS1Simple := filepath.Join(spacedDir, "run.ps1")
	if err := os.WriteFile(scriptPS1Simple, []byte("Write-Host ok"), 0o644); err != nil {
		t.Fatal(err)
	}

	expand := func(s string) string {
		return strings.ReplaceAll(s, "%CUSTOMDIR%", spacedDir)
	}

	tests := []struct {
		name string
		cmd  string
		want string
	}{
		{
			name: "quoted path with spaces and args",
			cmd:  `"` + spacedExe + `" --silent -k`,
			want: spacedExe,
		},
		{
			name: "unquoted path with spaces existing on disk",
			cmd:  spacedExe + ` --background`,
			want: spacedExe,
		},
		{
			name: "env var expansion",
			cmd:  `"%CUSTOMDIR%\helper app.exe" /autorun`,
			want: spacedExe,
		},
		{
			name: "rundll32 unwraps dll",
			cmd:  `rundll32.exe "` + payloadDLL + `",DllMain`,
			want: payloadDLL,
		},
		{
			name: "wscript unwraps script skipping flags",
			cmd:  `wscript.exe //B //Nologo "` + scriptVBS + `"`,
			want: scriptVBS,
		},
		{
			name: "wscript unwraps unquoted script with spaces after flags",
			cmd:  `wscript.exe //B //Nologo ` + scriptPS1Spaced,
			want: scriptPS1Spaced,
		},
		{
			name: "powershell unquoted script with spaces after flags",
			cmd:  `powershell.exe -NoProfile -ExecutionPolicy Bypass -File ` + scriptPS1Spaced,
			want: scriptPS1Spaced,
		},
		{
			name: "powershell quoted script with spaces after flags",
			cmd:  `powershell.exe -NoProfile -ExecutionPolicy Bypass -File "` + scriptPS1Spaced + `"`,
			want: scriptPS1Spaced,
		},
		{
			name: "powershell simple -File script",
			cmd:  `powershell.exe -File ` + scriptPS1Simple,
			want: scriptPS1Simple,
		},
		{
			name: "cmd /c unwraps inner target",
			cmd:  `cmd.exe /c "` + spacedExe + `"`,
			want: spacedExe,
		},
		{
			name: "winlogon userinit trailing comma",
			cmd:  spacedExe + `,`,
			want: spacedExe,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveTargetPath(tc.cmd, expand, defaultFileExists)
			if !strings.EqualFold(got, tc.want) {
				t.Fatalf("ResolveTargetPath(%q) = %q, want %q", tc.cmd, got, tc.want)
			}
		})
	}
}

func TestResolveTargetPathPowerShellFlagsNotSwallowed(t *testing.T) {
	// Even when the script does not exist on disk, flags + script must not be swallowed
	// as a single token that falls back to powershell.exe.
	neverExists := func(string) bool { return false }
	tests := []struct {
		name string
		cmd  string
		want string
	}{
		{
			name: "unquoted with spaces",
			cmd:  `powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Reports\my report.ps1`,
			want: `C:\Reports\my report.ps1`,
		},
		{
			name: "quoted with spaces",
			cmd:  `powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Reports\my report.ps1"`,
			want: `C:\Reports\my report.ps1`,
		},
		{
			name: "simple -File",
			cmd:  `powershell.exe -File C:\Reports\run.ps1`,
			want: `C:\Reports\run.ps1`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveTargetPath(tc.cmd, nil, neverExists)
			if !strings.EqualFold(got, tc.want) {
				t.Fatalf("ResolveTargetPath(%q) = %q, want %q", tc.cmd, got, tc.want)
			}
		})
	}
}

func hasRule(findings []model.RiskFinding, ruleID string, sev model.Severity) bool {
	for _, f := range findings {
		if f.RuleID == ruleID && f.Severity == sev {
			return true
		}
	}
	return false
}

func TestEvaluateRisksAllRules(t *testing.T) {
	t.Run("IFEO_DEBUGGER", func(t *testing.T) {
		e := model.Entry{Category: "ifeo", Name: "sethc.exe", Command: `C:\Windows\System32\cmd.exe`}
		got := EvaluateRisks(&e, e.Command)
		if !hasRule(got, RuleIFEODebugger, model.SeverityHigh) {
			t.Fatalf("expected IFEO_DEBUGGER HIGH, got %+v", got)
		}
	})

	t.Run("NON_STANDARD_WINLOGON Shell", func(t *testing.T) {
		e := model.Entry{Category: "winlogon", Name: "Shell", Command: `explorer.exe, C:\evil.exe`}
		got := EvaluateRisks(&e, e.Command)
		if !hasRule(got, RuleNonStandardWinlogon, model.SeverityHigh) {
			t.Fatalf("expected NON_STANDARD_WINLOGON HIGH, got %+v", got)
		}
		spoof := model.Entry{Category: "winlogon", Name: "Shell", Command: `C:\Users\Public\explorer.exe`}
		if got2 := EvaluateRisks(&spoof, spoof.Command); !hasRule(got2, RuleNonStandardWinlogon, model.SeverityHigh) {
			t.Fatalf("expected NON_STANDARD_WINLOGON HIGH for spoofed explorer.exe path, got %+v", got2)
		}
		spoofUI := model.Entry{Category: "winlogon", Name: "Userinit", Command: `C:\Temp\userinit.exe,`}
		if got3 := EvaluateRisks(&spoofUI, spoofUI.Command); !hasRule(got3, RuleNonStandardWinlogon, model.SeverityHigh) {
			t.Fatalf("expected NON_STANDARD_WINLOGON HIGH for spoofed userinit.exe path, got %+v", got3)
		}
	})

	t.Run("NON_STANDARD_WINLOGON standard values pass", func(t *testing.T) {
		shell := model.Entry{Category: "winlogon", Name: "Shell", Command: `explorer.exe`}
		if got := EvaluateRisks(&shell, shell.Command); len(got) != 0 {
			t.Fatalf("expected no findings for standard Shell, got %+v", got)
		}
		ui := model.Entry{Category: "winlogon", Name: "Userinit", Command: `C:\Windows\system32\userinit.exe,`}
		if got := EvaluateRisks(&ui, ui.Command); len(got) != 0 {
			t.Fatalf("expected no findings for standard Userinit, got %+v", got)
		}
	})

	t.Run("ENCODED_POWERSHELL", func(t *testing.T) {
		e := model.Entry{Category: "run", Name: "PS", Command: `powershell.exe -NoP -enc SQBFAFgA`}
		got := EvaluateRisks(&e, e.Command)
		if !hasRule(got, RuleEncodedPowerShell, model.SeverityHigh) {
			t.Fatalf("expected ENCODED_POWERSHELL HIGH, got %+v", got)
		}
	})

	t.Run("TEMP_OR_PUBLIC_EXEC", func(t *testing.T) {
		e := model.Entry{Category: "run", Name: "Drop", Command: `C:\Users\Public\updater.exe`, TargetPath: `C:\Users\Public\updater.exe`, TargetExists: true}
		got := EvaluateRisks(&e, e.Command)
		if !hasRule(got, RuleTempOrPublicExec, model.SeverityHigh) {
			t.Fatalf("expected TEMP_OR_PUBLIC_EXEC HIGH, got %+v", got)
		}
	})

	t.Run("LOLBIN_PERSISTENCE", func(t *testing.T) {
		e := model.Entry{Category: "tasks", Name: "Sync", Command: `mshta.exe https://example.com/a.hta`}
		got := EvaluateRisks(&e, e.Command)
		if !hasRule(got, RuleLOLBinPersistence, model.SeverityMedium) {
			t.Fatalf("expected LOLBIN_PERSISTENCE MEDIUM, got %+v", got)
		}
	})

	t.Run("MISSING_BINARY", func(t *testing.T) {
		e := model.Entry{Category: "run", Name: "Ghost", Command: `C:\Missing\app.exe`, TargetPath: `C:\Missing\app.exe`, TargetExists: false}
		got := EvaluateRisks(&e, e.Command)
		if !hasRule(got, RuleMissingBinary, model.SeverityMedium) {
			t.Fatalf("expected MISSING_BINARY MEDIUM, got %+v", got)
		}
	})

	t.Run("USER_WRITABLE_EXEC", func(t *testing.T) {
		e := model.Entry{Category: "run", Name: "Discord", Command: `C:\Users\Alice\AppData\Local\Discord\Update.exe`, TargetPath: `C:\Users\Alice\AppData\Local\Discord\Update.exe`, TargetExists: true}
		got := EvaluateRisks(&e, e.Command)
		if !hasRule(got, RuleUserWritableExec, model.SeverityInfo) {
			t.Fatalf("expected USER_WRITABLE_EXEC INFO, got %+v", got)
		}
	})
}
