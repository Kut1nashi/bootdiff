package analyze

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

var knownBinaryExts = []string{
	".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".dll", ".cpl", ".msc", ".scr", ".lnk", ".hta",
}

// ResolveTargetPath parses a Windows persistence command line and returns the best-effort
// path to the executable or payload file on disk.
func ResolveTargetPath(rawCmd string, expandFn func(string) string, existsFn func(string) bool) string {
	if expandFn == nil {
		expandFn = func(s string) string { return s }
	}
	if existsFn == nil {
		existsFn = defaultFileExists
	}

	cmd := strings.TrimSpace(rawCmd)
	if cmd == "" {
		return ""
	}
	cmd = expandFn(cmd)
	cmd = strings.TrimSpace(cmd)

	// Normalize NT kernel path prefixes sometimes found in service ImagePath entries.
	if strings.HasPrefix(cmd, `\??\`) {
		cmd = cmd[4:]
	} else if strings.HasPrefix(strings.ToLower(cmd), `\systemroot\`) {
		sysRoot := os.Getenv("SystemRoot")
		if sysRoot == "" {
			sysRoot = `C:\Windows`
		}
		cmd = filepath.Join(sysRoot, cmd[len(`\systemroot\`):])
	}

	// Unwrap leading executable and arguments.
	exe, rest := splitFirstToken(cmd, existsFn)
	if exe == "" {
		return ""
	}
	// Strip trailing commas used by Winlogon Userinit (e.g. "C:\Windows\system32\userinit.exe,").
	if !existsFn(exe) && strings.Contains(exe, ",") {
		cand := strings.TrimSpace(strings.TrimRight(exe, ","))
		if cand != "" {
			exe = cand
		}
	}
	exe = normalizeSystemRelative(exe)

	// Unwrap common LOLBins to inspect their actual payload target when it is a local file.
	base := strings.ToLower(filepath.Base(exe))
	if unwrapped := unwrapLOLBin(base, rest, expandFn, existsFn); unwrapped != "" {
		return normalizeSystemRelative(unwrapped)
	}

	if existsFn(exe) {
		return exe
	}

	// If exe has no directory separator, try PATH lookup (e.g. explorer.exe, svchost.exe).
	if !strings.ContainsAny(exe, `\/:`) {
		if found, err := exec.LookPath(exe); err == nil {
			return found
		}
		// Try appending .exe for bare names.
		if filepath.Ext(exe) == "" {
			if found, err := exec.LookPath(exe + ".exe"); err == nil {
				return found
			}
		}
	}

	return exe
}

func unwrapLOLBin(base, rest string, expandFn func(string) string, existsFn func(string) bool) string {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return ""
	}

	switch base {
	case "rundll32.exe", "rundll32":
		// rundll32.exe "C:\path\lib.dll",EntryPoint
		dll, _ := splitFirstToken(rest, existsFn)
		if idx := strings.Index(dll, ","); idx >= 0 {
			dll = strings.TrimSpace(dll[:idx])
		}
		dll = strings.Trim(dll, `"`)
		if dll != "" && !isURIScheme(dll) {
			return dll
		}
	case "wscript.exe", "wscript", "cscript.exe", "cscript":
		// Skip //B, //Nologo, etc. flags to reach the script file.
		r := rest
		for r != "" {
			tok, next := splitFlagToken(r)
			if strings.HasPrefix(tok, "//") || strings.HasPrefix(tok, "-") || (strings.HasPrefix(tok, "/") && len(tok) <= 3) {
				r = strings.TrimSpace(next)
				continue
			}
			// Re-parse the script target from r using splitFirstToken so unquoted paths with spaces work.
			script, _ := splitFirstToken(r, existsFn)
			if script != "" && !isURIScheme(script) {
				return script
			}
			break
		}
	case "mshta.exe", "mshta":
		tok, _ := splitFirstToken(rest, existsFn)
		if tok != "" && !isURIScheme(tok) && !strings.HasPrefix(strings.ToLower(tok), "javascript:") && !strings.HasPrefix(strings.ToLower(tok), "vbscript:") {
			return tok
		}
	case "powershell.exe", "powershell", "pwsh.exe", "pwsh":
		// Extract path after -File / -f if present; scan flags strictly on whitespace/quotes.
		r := rest
		for r != "" {
			tok, next := splitFlagToken(r)
			low := strings.ToLower(tok)
			if low == "-file" || low == "-f" {
				script, _ := splitFirstToken(strings.TrimSpace(next), existsFn)
				if script != "" && !isURIScheme(script) {
					return script
				}
				break
			}
			r = strings.TrimSpace(next)
		}
	case "cmd.exe", "cmd":
		// Extract inner command after /c or /k if it looks like a file path.
		low := strings.ToLower(rest)
		for _, flag := range []string{"/c ", "/k "} {
			if idx := strings.Index(low, flag); idx >= 0 {
				inner := strings.TrimSpace(rest[idx+len(flag):])
				inner = strings.TrimSpace(strings.TrimPrefix(strings.TrimSuffix(inner, `"`), `"`))
				if inner != "" {
					tok, _ := splitFirstToken(inner, existsFn)
					if tok != "" && !isURIScheme(tok) && (strings.ContainsAny(tok, `\/:`) || hasKnownExt(tok)) {
						return tok
					}
				}
				break
			}
		}
	}
	return ""
}

// splitFlagToken splits the first token strictly on quotes or whitespace.
// Unlike splitFirstToken, it never probes multi-word prefixes as file paths,
// preventing CLI flags plus a trailing script name from being swallowed as one token.
func splitFlagToken(s string) (token, rest string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	if s[0] == '"' {
		end := strings.IndexByte(s[1:], '"')
		if end >= 0 {
			return s[1 : 1+end], strings.TrimSpace(s[1+end+1:])
		}
		return s[1:], ""
	}
	idx := strings.IndexAny(s, " \t")
	if idx < 0 {
		return s, ""
	}
	return s[:idx], strings.TrimSpace(s[idx+1:])
}

// splitFirstToken extracts the first token from a Windows command line.
// For unquoted paths with spaces, it probes space boundaries and prefers existing files
// or tokens ending with a known executable/script extension.
func splitFirstToken(s string, existsFn func(string) bool) (token, rest string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	if s[0] == '"' {
		end := strings.IndexByte(s[1:], '"')
		if end >= 0 {
			return s[1 : 1+end], strings.TrimSpace(s[1+end+1:])
		}
		return s[1:], ""
	}

	// Single token without spaces.
	if !strings.ContainsAny(s, " \t") {
		return s, ""
	}

	// Probe prefixes ending at whitespace boundaries to handle unquoted paths with spaces
	// like: C:\Program Files\Vendor\My App.exe --flag
	var extMatchToken string
	var extMatchIdx int = -1
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' {
			cand := s[:i]
			if existsFn(cand) {
				return cand, strings.TrimSpace(s[i+1:])
			}
			if extMatchIdx < 0 && hasKnownExt(cand) {
				extMatchToken = cand
				extMatchIdx = i
			}
		}
	}
	// Check full string as a path with spaces (no arguments).
	if existsFn(s) {
		return s, ""
	}
	if extMatchIdx > 0 {
		return extMatchToken, strings.TrimSpace(s[extMatchIdx+1:])
	}
	if hasKnownExt(s) {
		return s, ""
	}

	// Default: split on first whitespace.
	idx := strings.IndexAny(s, " \t")
	return s[:idx], strings.TrimSpace(s[idx+1:])
}

func hasKnownExt(p string) bool {
	// Strip rundll32 trailing ,Entry if present.
	if idx := strings.Index(p, ","); idx >= 0 {
		p = p[:idx]
	}
	ext := strings.ToLower(filepath.Ext(p))
	for _, k := range knownBinaryExts {
		if ext == k {
			return true
		}
	}
	return false
}

func normalizeSystemRelative(p string) string {
	low := strings.ToLower(p)
	if strings.HasPrefix(low, `system32\`) || strings.HasPrefix(low, `syswow64\`) {
		sysRoot := os.Getenv("SystemRoot")
		if sysRoot == "" {
			sysRoot = `C:\Windows`
		}
		return filepath.Join(sysRoot, p)
	}
	return p
}

func isURIScheme(s string) bool {
	low := strings.ToLower(s)
	return strings.HasPrefix(low, "http://") ||
		strings.HasPrefix(low, "https://") ||
		strings.HasPrefix(low, "ftp://") ||
		strings.HasPrefix(low, "file://")
}

func defaultFileExists(p string) bool {
	if p == "" {
		return false
	}
	info, err := os.Stat(p)
	if err != nil {
		return false
	}
	return !info.IsDir()
}
