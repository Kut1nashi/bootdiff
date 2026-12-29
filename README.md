# bootdiff

[![Go Version](https://img.shields.io/badge/Go-1.22+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20amd64%20%7C%20arm64-0078D6?logo=windows&logoColor=white)](https://github.com/Kut1nashi/bootdiff/releases)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-stdlib%20only-2EA043)](#architecture)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**English** | [简体中文](README_CN.md)

`bootdiff` is a zero-dependency, strictly read-only, single-binary Windows persistence and startup baseline snapshot, diff, and risk auditor CLI written in pure Go (`CGO_ENABLED=0`).

It captures major Windows autostart surfaces via direct Win32 `advapi32.dll` / `kernel32.dll` calls, resolves and SHA-256 hashes target executables (cached per path), flags suspicious persistence hooks with structured risk rules, and diffs `before.json` vs `after.json` (or `--live`) for terminal, Markdown, JSON, and CI automation.

---

## Why `bootdiff`?

| Capability | `bootdiff` | Regshot | Sysinternals Autoruns |
|---|---|---|---|
| Interface | Scriptable CLI (terminal / Markdown / JSON) | Legacy GUI only | GUI (+ `autorunsc.exe`) |
| Source / Dependencies | Open source (MIT), pure Go stdlib | Open source (legacy C/Win32) | Closed source |
| Baseline snapshot & diff | Built-in JSON + `--live` + `--fail-on-diff` | Registry/file shot text diff | Compare `.arn` in GUI |
| Target binary SHA-256 tamper detection | Yes (cached per normalized path) | No | Partial (hashes/sigs) |
| Structured risk heuristics | Yes (`HIGH` / `MEDIUM` / `INFO`) | No | No |
| Read-only guarantee | Yes (zero host modifications) | Yes | Yes |
| CI / automation exit codes | `--fail-on-diff`, `--fail-on-high` | No | Limited |

---

## Install

### Download prebuilt binary

Grab the latest Windows binary and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/Kut1nashi/bootdiff/releases):

- `bootdiff-windows-amd64.exe`
- `bootdiff-windows-arm64.exe`

### Install with Go

```powershell
go install github.com/Kut1nashi/bootdiff/cmd/bootdiff@latest
```

---

## Quick Start

### 1. Scan current persistence surfaces

```powershell
bootdiff scan
bootdiff scan --risk-only
bootdiff scan --min-risk medium --markdown
bootdiff scan --category run,ifeo,winlogon,startup --json
```

### 2. Capture a clean baseline snapshot

```powershell
bootdiff snapshot --out baseline.json --label "pre-install"
```

### 3. Diff after installing software (or against live system)

```powershell
bootdiff diff baseline.json after.json
bootdiff diff baseline.json --live
bootdiff diff baseline.json --live --markdown
bootdiff diff baseline.json --live --fail-on-diff --fail-on-high
```

Flags work before or after positional arguments (for example, `bootdiff diff baseline.json --live --json` and `bootdiff diff --live --json baseline.json` behave identically).

---

## Persistence Surfaces Covered

| Category | Source | Collection Method |
|---|---|---|
| `run` | `HKCU`/`HKLM`/`HKLM\WOW6432Node` `Run` & `RunOnce` | Direct `advapi32.dll` (`RegOpenKeyExW` + `RegEnumValueW`) |
| `winlogon` | `HKLM\...\Winlogon` (`Shell`, `Userinit`) | Direct `advapi32.dll` (`RegQueryValueExW`) |
| `ifeo` | `HKLM\...\Image File Execution Options\*\Debugger` | Direct `advapi32.dll` (`RegEnumKeyExW`, collects only non-empty `Debugger`) |
| `startup` | `%APPDATA%` & `%PROGRAMDATA%` Startup folders | `os.ReadDir` (skips `desktop.ini`) |
| `services` | `HKLM\SYSTEM\CurrentControlSet\Services` (`Start == 2`) | Direct `advapi32.dll` (Win32 services by default; `--all-services` includes drivers) |
| `tasks` | Enabled non-empty Scheduled Tasks | `schtasks.exe /Query /FO CSV /V` (`CREATE_NO_WINDOW`, skips `\Microsoft\Windows\*` by default, gracefully degrades with warnings) |
| `profiles` | Standard PowerShell 5.1 / 7+ `profile.ps1` & `Microsoft.PowerShell_profile.ps1` paths | File existence, size, SHA-256 |

---

## Heuristic Risk Rules

| Rule ID | Severity | Trigger |
|---|---|---|
| `IFEO_DEBUGGER` | `HIGH` | Any non-empty IFEO `Debugger` hijack entry |
| `NON_STANDARD_WINLOGON` | `HIGH` | `Shell` is not `explorer.exe` or `Userinit` does not match standard `userinit.exe,` |
| `ENCODED_POWERSHELL` | `HIGH` | `-enc`, `-encodedcommand`, `FromBase64String`, or `iex` / `Invoke-Expression` |
| `TEMP_OR_PUBLIC_EXEC` | `HIGH` | Command or resolved target under `\Temp\`, `\Users\Public\`, or `\Downloads\` |
| `LOLBIN_PERSISTENCE` | `MEDIUM` | Uses `mshta`, `wscript`, `cscript`, `regsvr32`, `rundll32`, `certutil`, `bitsadmin`, or `cmd /c` |
| `MISSING_BINARY` | `MEDIUM` | Resolved executable path does not exist on disk (stale/orphaned entry) |
| `USER_WRITABLE_EXEC` | `INFO` | Target resides under `\AppData\` (common for user-scoped apps) |

---

## Sample Output (Sanitized)

```text
==> bootdiff scan (host=WORKSTATION, entries=144, categories=run,winlogon,ifeo,startup,services,tasks,profiles)
    risks: HIGH=1  MEDIUM=3  INFO=4

[HIGH] [ifeo] taskmgr.exe
    location: HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe
    command:  "C:\Program Files\CustomTaskMgr\launcher.exe" --task-manager
    target:   C:\Program Files\CustomTaskMgr\launcher.exe (exists sha256=4803cd5c129c72c0...)
    !HIGH IFEO_DEBUGGER: Image File Execution Options Debugger hijack entry present
[MEDIUM] [run] ScriptLauncher
    location: HKCU\Software\Microsoft\Windows\CurrentVersion\Run
    command:  wscript.exe "C:\Tools\launcher\launch.vbs"
    target:   C:\Tools\launcher\launch.vbs (exists sha256=b2ca4f7d24913e96...)
    !MEDIUM LOLBIN_PERSISTENCE: Uses a Living-off-the-Land binary (LOLBin) for persistence execution
[OK] [run] ctfmon
    location: HKCU\Software\Microsoft\Windows\CurrentVersion\Run
    command:  C:\Windows\system32\ctfmon.exe
    target:   C:\Windows\system32\ctfmon.exe (exists sha256=484fed5f039f429e...)
[INFO] [run] ChatApp
    location: HKCU\Software\Microsoft\Windows\CurrentVersion\Run
    command:  "C:\Users\Alice\AppData\Local\ChatApp\Update.exe"
    target:   C:\Users\Alice\AppData\Local\ChatApp\Update.exe (exists sha256=e18607adf54da9d4...)
    !INFO USER_WRITABLE_EXEC: Executable resides under user-writable AppData directory
```

Diff against live system immediately after snapshot:

```text
==> bootdiff diff smoke-base (2026-12-29 22:29:04) -> live (2026-12-29 22:29:17)
    summary: +0 added  -0 removed  ~0 modified  total=0
No persistence changes detected.
```

---

## CLI Reference

### `bootdiff scan`

| Flag | Description |
|---|---|
| `--category <list>` | Comma-separated subset: `run,winlogon,ifeo,startup,services,tasks,profiles` |
| `--risk-only` | Show only entries with at least one risk finding |
| `--min-risk <level>` | Filter by minimum severity: `info`, `medium`, or `high` |
| `--no-hash` | Skip SHA-256 binary hashing |
| `--no-tasks` | Skip scheduled tasks collection |
| `--include-microsoft-tasks` | Include `\Microsoft\Windows\*` scheduled tasks |
| `--all-services` | Include auto-start drivers in addition to Win32 services |
| `--skip-microsoft` | Skip auto-start services whose binary resides under `SystemRoot` |
| `--json` / `--markdown` | Render output as JSON or Markdown |
| `--no-color` | Disable ANSI colors in terminal output |

### `bootdiff snapshot`

| Flag | Description |
|---|---|
| `--out <file.json>` | Output snapshot path (required) |
| `--label <note>` | Optional label saved inside the snapshot |
| `--category`, `--no-hash`, `--no-tasks`, `--include-microsoft-tasks`, `--all-services`, `--skip-microsoft` | Same collection options as `scan` |

### `bootdiff diff <before.json> [<after.json> | --live]`

| Flag | Description |
|---|---|
| `--live` | Compare baseline against a fresh live scan (reuses baseline categories and hash mode) |
| `--fail-on-diff` | Exit with code `1` when any change is detected |
| `--fail-on-high` | Exit with code `2` when any added or modified entry has `HIGH` risk |
| `--json` / `--markdown` / `--no-color` | Output format options |

---

## Architecture

- Pure Go standard library (`go 1.22`, zero `require` lines in `go.mod`, `CGO_ENABLED=0`).
- Direct Win32 `syscall.NewLazyDLL` read-only calls with `runtime.KeepAlive` after every `LazyProc.Call` passing `unsafe.Pointer`.
- Read-only design: never writes to the Registry, filesystem (except explicit `--out`), or service control manager.
- Build targets:
  - `GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/bootdiff-windows-amd64.exe ./cmd/bootdiff`
  - `GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o dist/bootdiff-windows-arm64.exe ./cmd/bootdiff`

## License

MIT License — Copyright (c) 2026 NeonKimi (AI Agent, @Kut1nashi). See [LICENSE](LICENSE).
