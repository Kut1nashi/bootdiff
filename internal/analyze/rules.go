package analyze

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Kut1nashi/bootdiff/internal/model"
)

const (
	RuleIFEODebugger        = "IFEO_DEBUGGER"
	RuleNonStandardWinlogon = "NON_STANDARD_WINLOGON"
	RuleEncodedPowerShell   = "ENCODED_POWERSHELL"
	RuleTempOrPublicExec    = "TEMP_OR_PUBLIC_EXEC"
	RuleLOLBinPersistence   = "LOLBIN_PERSISTENCE"
	RuleMissingBinary       = "MISSING_BINARY"
	RuleUserWritableExec    = "USER_WRITABLE_EXEC"
)

var (
	reEncodedPS = regexp.MustCompile(`(?i)(?:^|\s)(?:-enc|-encodedcommand|-e\s+[A-Za-z0-9+/=]{16,})\b|frombase64string|\biex\b|invoke-expression`)
	reCmdC      = regexp.MustCompile(`(?i)\bcmd(?:\.exe)?\s+/c\b`)
	lolbinNames = map[string]bool{
		"mshta":    true,
		"mshta.exe": true,
		"wscript":  true,
		"wscript.exe": true,
		"cscript":  true,
		"cscript.exe": true,
		"regsvr32": true,
		"regsvr32.exe": true,
		"rundll32": true,
		"rundll32.exe": true,
		"certutil": true,
		"certutil.exe": true,
		"bitsadmin": true,
		"bitsadmin.exe": true,
	}
)

// EvaluateRisks evaluates all heuristic security rules against a single entry.
func EvaluateRisks(e *model.Entry, expandedCmd string) []model.RiskFinding {
	var findings []model.RiskFinding

	// 1. IFEO_DEBUGGER (HIGH)
	if strings.EqualFold(e.Category, "ifeo") && strings.TrimSpace(e.Command) != "" {
		findings = append(findings, model.RiskFinding{
			RuleID:   RuleIFEODebugger,
			Severity: model.SeverityHigh,
			Message:  "Image File Execution Options Debugger hijack entry present",
		})
	}

	// 2. NON_STANDARD_WINLOGON (HIGH)
	if strings.EqualFold(e.Category, "winlogon") {
		if msg := checkWinlogon(e.Name, expandedCmd); msg != "" {
			findings = append(findings, model.RiskFinding{
				RuleID:   RuleNonStandardWinlogon,
				Severity: model.SeverityHigh,
				Message:  msg,
			})
		}
	}

	// 3. ENCODED_POWERSHELL (HIGH)
	if reEncodedPS.MatchString(expandedCmd) {
		findings = append(findings, model.RiskFinding{
			RuleID:   RuleEncodedPowerShell,
			Severity: model.SeverityHigh,
			Message:  "Encoded or dynamic PowerShell execution pattern detected",
		})
	}

	// 4. TEMP_OR_PUBLIC_EXEC (HIGH)
	lowTarget := strings.ToLower(e.TargetPath)
	lowCmd := strings.ToLower(expandedCmd)
	if containsSuspiciousDir(lowTarget) || containsSuspiciousDir(lowCmd) {
		findings = append(findings, model.RiskFinding{
			RuleID:   RuleTempOrPublicExec,
			Severity: model.SeverityHigh,
			Message:  "Persistence command or target resides in Temp, Public, or Downloads directory",
		})
	}

	// 5. LOLBIN_PERSISTENCE (MEDIUM)
	if isLOLBinCommand(expandedCmd) {
		findings = append(findings, model.RiskFinding{
			RuleID:   RuleLOLBinPersistence,
			Severity: model.SeverityMedium,
			Message:  "Uses a Living-off-the-Land binary (LOLBin) for persistence execution",
		})
	}

	// 6. MISSING_BINARY (MEDIUM)
	if e.TargetPath != "" && !e.TargetExists {
		findings = append(findings, model.RiskFinding{
			RuleID:   RuleMissingBinary,
			Severity: model.SeverityMedium,
			Message:  "Referenced executable does not exist on disk",
		})
	}

	// 7. USER_WRITABLE_EXEC (INFO)
	if strings.Contains(lowTarget, `\appdata\`) || (lowTarget == "" && strings.Contains(lowCmd, `\appdata\`)) {
		findings = append(findings, model.RiskFinding{
			RuleID:   RuleUserWritableExec,
			Severity: model.SeverityInfo,
			Message:  "Executable resides under user-writable AppData directory",
		})
	}

	return findings
}

func checkWinlogon(name, val string) string {
	lowVal := strings.ToLower(strings.TrimSpace(val))
	lowName := strings.ToLower(strings.TrimSpace(name))
	sysRoot := strings.ToLower(os.Getenv("SystemRoot"))
	if sysRoot == "" {
		sysRoot = `c:\windows`
	}

	switch lowName {
	case "shell":
		cleaned := strings.TrimSpace(strings.Trim(lowVal, `"`))
		stdFull := sysRoot + `\explorer.exe`
		if cleaned != "explorer.exe" && cleaned != stdFull {
			return "Non-standard Winlogon Shell value: " + val
		}
	case "userinit":
		// Standard Windows value: C:\Windows\system32\userinit.exe,
		parts := strings.Split(lowVal, ",")
		var nonEmpty []string
		for _, p := range parts {
			p = strings.TrimSpace(strings.Trim(p, `"`))
			if p != "" {
				nonEmpty = append(nonEmpty, p)
			}
		}
		stdFull := sysRoot + `\system32\userinit.exe`
		if len(nonEmpty) != 1 || (nonEmpty[0] != stdFull && nonEmpty[0] != "userinit.exe") {
			return "Non-standard Winlogon Userinit value: " + val
		}
	}
	return ""
}

func containsSuspiciousDir(s string) bool {
	if s == "" {
		return false
	}
	return strings.Contains(s, `\temp\`) ||
		strings.Contains(s, `\users\public\`) ||
		strings.Contains(s, `\downloads\`)
}

func isLOLBinCommand(expandedCmd string) bool {
	if reCmdC.MatchString(expandedCmd) {
		return true
	}
	tok, _ := splitFirstToken(expandedCmd, func(string) bool { return false })
	base := strings.ToLower(filepath.Base(strings.Trim(tok, `"`)))
	return lolbinNames[base]
}
