//go:build windows

package collect

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"syscall"

	"github.com/Kut1nashi/bootdiff/internal/model"
)

const createNoWindow = 0x08000000

func collectScheduledTasks(includeMicrosoft bool) ([]model.Entry, []string) {
	cmd := exec.Command("schtasks.exe", "/Query", "/FO", "CSV", "/V")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	out, err := cmd.Output()
	if err != nil {
		return nil, []string{fmt.Sprintf("tasks: schtasks.exe failed (continuing without tasks): %v", err)}
	}
	text := decodeConsoleBytes(out)
	entries, warn := parseSchtasksCSV(text, includeMicrosoft)
	var warnings []string
	if warn != "" {
		warnings = append(warnings, warn)
	}
	return entries, warnings
}

func parseSchtasksCSV(text string, includeMicrosoft bool) ([]model.Entry, string) {
	// Strip UTF-8 BOM if present.
	text = strings.TrimPrefix(text, "\uFEFF")
	r := csv.NewReader(bytes.NewBufferString(text))
	r.LazyQuotes = true
	r.FieldsPerRecord = -1

	header, err := r.Read()
	if err != nil {
		return nil, fmt.Sprintf("tasks: failed to parse schtasks CSV header: %v", err)
	}

	idxName, idxRun, idxState := findSchtasksColumns(header)
	if idxName < 0 || idxRun < 0 {
		return nil, "tasks: unrecognized schtasks CSV format; skipping scheduled tasks"
	}

	seen := make(map[string]bool)
	var entries []model.Entry

	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			continue
		}
		if idxName >= len(rec) || idxRun >= len(rec) {
			continue
		}

		// Skip repeated header lines emitted between folders.
		taskName := strings.TrimSpace(rec[idxName])
		if taskName == "" || taskName == header[idxName] || !strings.HasPrefix(taskName, `\`) {
			continue
		}
		if !includeMicrosoft && strings.HasPrefix(strings.ToLower(taskName), `\microsoft\windows\`) {
			continue
		}

		taskToRun := strings.TrimSpace(rec[idxRun])
		if taskToRun == "" || strings.EqualFold(taskToRun, "N/A") || strings.EqualFold(taskToRun, "COM handler") {
			continue
		}

		enabled := true
		if idxState >= 0 && idxState < len(rec) {
			state := strings.ToLower(strings.TrimSpace(rec[idxState]))
			if state == "disabled" || strings.Contains(state, "禁用") || strings.Contains(state, "停用") {
				enabled = false
			}
		}
		if !enabled {
			continue
		}

		dedupKey := strings.ToLower(taskName) + "|" + strings.ToLower(taskToRun)
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true

		folder, name := splitTaskPath(taskName)
		entries = append(entries, model.Entry{
			Category: CategoryTasks,
			Location: folder,
			Name:     name,
			Command:  taskToRun,
			Enabled:  true,
		})
	}
	return entries, ""
}

func findSchtasksColumns(header []string) (idxName, idxRun, idxState int) {
	idxName, idxRun, idxState = -1, -1, -1
	for i, raw := range header {
		h := strings.ToLower(strings.TrimSpace(raw))
		switch h {
		case "taskname", "task name", "任务名":
			if idxName < 0 {
				idxName = i
			}
		case "task to run", "要运行的任务":
			if idxRun < 0 {
				idxRun = i
			}
		case "scheduled task state", "计划任务状态":
			if idxState < 0 {
				idxState = i
			}
		}
	}
	// Positional fallback for standard `schtasks /Query /FO CSV /V` layout on unknown locales.
	if (idxName < 0 || idxRun < 0) && len(header) >= 12 {
		if idxName < 0 {
			idxName = 1
		}
		if idxRun < 0 {
			idxRun = 8
		}
		if idxState < 0 {
			idxState = 11
		}
	}
	return idxName, idxRun, idxState
}

func splitTaskPath(full string) (folder, name string) {
	i := strings.LastIndex(full, `\`)
	if i < 0 {
		return `\`, full
	}
	if i == 0 {
		return `\`, full[1:]
	}
	return full[:i+1], full[i+1:]
}
