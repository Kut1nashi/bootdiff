//go:build windows

package collect

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"os/exec"
	"sort"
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
	return parseSchtasksCSV(text, includeMicrosoft)
}

type taskStateKind int

const (
	taskStateUnknown taskStateKind = iota
	taskStateEnabled
	taskStateDisabled
)

func classifyTaskState(raw string) taskStateKind {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return taskStateUnknown
	}
	if s == "disabled" || strings.Contains(s, "禁用") || strings.Contains(s, "停用") {
		return taskStateDisabled
	}
	if s == "enabled" || s == "ready" || s == "running" || s == "queued" ||
		strings.Contains(s, "已启用") || strings.Contains(s, "就绪") || strings.Contains(s, "正在运行") {
		return taskStateEnabled
	}
	return taskStateUnknown
}

type taskGroup struct {
	taskName string
	actions  []string
	seenAct  map[string]bool
	enabled  bool
}

func parseSchtasksCSV(text string, includeMicrosoft bool) ([]model.Entry, []string) {
	// Strip UTF-8 BOM if present.
	text = strings.TrimPrefix(text, "\uFEFF")
	r := csv.NewReader(bytes.NewBufferString(text))
	r.LazyQuotes = true
	r.FieldsPerRecord = -1

	header, err := r.Read()
	if err != nil {
		return nil, []string{fmt.Sprintf("tasks: failed to parse schtasks CSV header: %v", err)}
	}

	idxName, idxRun, idxState := findSchtasksColumns(header)
	if idxName < 0 || idxRun < 0 {
		return nil, []string{"tasks: unrecognized schtasks CSV format; skipping scheduled tasks"}
	}

	groups := make(map[string]*taskGroup)
	var skippedRows int
	var unknownStateRows int
	var firstUnknownState string
	missingStateCol := idxState < 0

	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			skippedRows++
			continue
		}
		if idxName >= len(rec) || idxRun >= len(rec) {
			skippedRows++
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

		stateKind := taskStateUnknown
		if idxState >= 0 && idxState < len(rec) {
			rawState := strings.TrimSpace(rec[idxState])
			stateKind = classifyTaskState(rawState)
			if stateKind == taskStateUnknown {
				unknownStateRows++
				if firstUnknownState == "" {
					firstUnknownState = rawState
				}
			}
		} else {
			unknownStateRows++
		}
		if stateKind == taskStateDisabled {
			continue
		}

		gKey := strings.ToLower(taskName)
		g, ok := groups[gKey]
		if !ok {
			g = &taskGroup{
				taskName: taskName,
				seenAct:  make(map[string]bool),
			}
			groups[gKey] = g
		}
		// Only mark the entry as confirmed enabled when at least one row reported an explicit enabled state.
		if stateKind == taskStateEnabled {
			g.enabled = true
		}

		actKey := strings.ToLower(taskToRun)
		if !g.seenAct[actKey] {
			g.seenAct[actKey] = true
			g.actions = append(g.actions, taskToRun)
		}
	}

	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	entries := make([]model.Entry, 0, len(keys))
	for _, k := range keys {
		g := groups[k]
		sort.Slice(g.actions, func(i, j int) bool {
			li, lj := strings.ToLower(g.actions[i]), strings.ToLower(g.actions[j])
			if li != lj {
				return li < lj
			}
			return g.actions[i] < g.actions[j]
		})
		folder, name := splitTaskPath(g.taskName)
		entries = append(entries, model.Entry{
			Category: CategoryTasks,
			Location: folder,
			Name:     name,
			Command:  strings.Join(g.actions, " ; "),
			Enabled:  g.enabled,
		})
	}

	var warnings []string
	if skippedRows > 0 {
		warnings = append(warnings, fmt.Sprintf("tasks: skipped %d malformed CSV row(s)", skippedRows))
	}
	if missingStateCol {
		warnings = append(warnings, "tasks: scheduled task state column not found; task enablement is unconfirmed")
	} else if unknownStateRows > 0 {
		if firstUnknownState != "" {
			warnings = append(warnings, fmt.Sprintf("tasks: %d row(s) had missing or unrecognized task state (first: %q); marked unconfirmed (enabled=false)", unknownStateRows, firstUnknownState))
		} else {
			warnings = append(warnings, fmt.Sprintf("tasks: %d row(s) had missing task state; marked unconfirmed (enabled=false)", unknownStateRows))
		}
	}
	return entries, warnings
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
