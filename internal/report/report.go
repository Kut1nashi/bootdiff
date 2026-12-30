package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/Kut1nashi/bootdiff/internal/model"
)

const (
	ansiReset  = "\x1b[0m"
	ansiRed    = "\x1b[31m"
	ansiYellow = "\x1b[33m"
	ansiGreen  = "\x1b[32m"
	ansiCyan   = "\x1b[36m"
	ansiDim    = "\x1b[2m"
	ansiBold   = "\x1b[1m"
)

// Format specifies the output representation.
type Format string

const (
	FormatTerminal Format = "terminal"
	FormatMarkdown Format = "markdown"
	FormatJSON     Format = "json"
)

// Options controls report rendering.
type Options struct {
	Format  Format
	NoColor bool
}

// RenderScan writes a snapshot/scan report to w.
func RenderScan(w io.Writer, snap *model.Snapshot, opts Options) error {
	switch opts.Format {
	case FormatJSON:
		return writeJSON(w, snap)
	case FormatMarkdown:
		return renderScanMarkdown(w, snap)
	default:
		return renderScanTerminal(w, snap, !opts.NoColor)
	}
}

// RenderDiff writes a diff report to w.
func RenderDiff(w io.Writer, dr *model.DiffReport, opts Options) error {
	switch opts.Format {
	case FormatJSON:
		return writeJSON(w, dr)
	case FormatMarkdown:
		return renderDiffMarkdown(w, dr)
	default:
		return renderDiffTerminal(w, dr, !opts.NoColor)
	}
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func colorize(color, text string, enabled bool) string {
	if !enabled {
		return text
	}
	return color + text + ansiReset
}

func severityColor(s model.Severity) string {
	switch s {
	case model.SeverityHigh:
		return ansiRed
	case model.SeverityMedium:
		return ansiYellow
	case model.SeverityInfo:
		return ansiCyan
	default:
		return ansiDim
	}
}

func renderScanTerminal(w io.Writer, snap *model.Snapshot, color bool) error {
	highCount, medCount, infoCount := countRisks(snap.Entries)
	fmt.Fprintf(w, "%s bootdiff scan (host=%s, entries=%d, categories=%s)\n",
		colorize(ansiBold, "==>", color),
		snap.Hostname,
		len(snap.Entries),
		strings.Join(snap.Categories, ","),
	)
	fmt.Fprintf(w, "    risks: %s  %s  %s\n",
		colorize(ansiRed, fmt.Sprintf("HIGH=%d", highCount), color),
		colorize(ansiYellow, fmt.Sprintf("MEDIUM=%d", medCount), color),
		colorize(ansiCyan, fmt.Sprintf("INFO=%d", infoCount), color),
	)
	for _, warn := range snap.Warnings {
		fmt.Fprintf(w, "%s %s\n", colorize(ansiYellow, "[WARN]", color), warn)
	}
	if len(snap.Entries) == 0 {
		fmt.Fprintln(w, "No matching persistence entries found.")
		return nil
	}
	fmt.Fprintln(w)

	for _, e := range snap.Entries {
		sev := e.MaxSeverity()
		tag := "[OK]"
		tagColor := ansiGreen
		if sev != "" {
			tag = "[" + string(sev) + "]"
			tagColor = severityColor(sev)
		}
		fmt.Fprintf(w, "%s [%s] %s\n", colorize(tagColor, tag, color), e.Category, colorize(ansiBold, e.Name, color))
		fmt.Fprintf(w, "    location: %s\n", e.Location)
		fmt.Fprintf(w, "    command:  %s\n", e.Command)
		if e.TargetPath != "" {
			status := "exists"
			if !e.TargetExists {
				status = "MISSING"
			}
			hashInfo := ""
			if e.TargetSHA256 != "" {
				short := e.TargetSHA256
				if len(short) > 16 {
					short = short[:16] + "..."
				}
				hashInfo = " sha256=" + short
			}
			fmt.Fprintf(w, "    target:   %s (%s%s)\n", e.TargetPath, status, hashInfo)
		}
		for _, r := range e.Risks {
			fmt.Fprintf(w, "    %s %s: %s\n",
				colorize(severityColor(r.Severity), "!"+string(r.Severity), color),
				r.RuleID,
				r.Message,
			)
		}
	}
	return nil
}

func renderScanMarkdown(w io.Writer, snap *model.Snapshot) error {
	highCount, medCount, infoCount := countRisks(snap.Entries)
	fmt.Fprintf(w, "# bootdiff Scan Report\n\n")
	fmt.Fprintf(w, "- **Host**: `%s`\n", snap.Hostname)
	fmt.Fprintf(w, "- **Captured**: `%s`\n", snap.CapturedAt.Format("2006-01-02T15:04:05Z07:00"))
	fmt.Fprintf(w, "- **Entries**: %d\n", len(snap.Entries))
	fmt.Fprintf(w, "- **Risks**: HIGH=%d, MEDIUM=%d, INFO=%d\n\n", highCount, medCount, infoCount)
	if len(snap.Warnings) > 0 {
		fmt.Fprintf(w, "## Warnings\n\n")
		for _, warn := range snap.Warnings {
			fmt.Fprintf(w, "- %s\n", warn)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "| Severity | Category | Name | Location | Command | SHA-256 | Findings |\n")
	fmt.Fprintf(w, "|---|---|---|---|---|---|---|\n")
	for _, e := range snap.Entries {
		sev := string(e.MaxSeverity())
		if sev == "" {
			sev = "OK"
		}
		shortHash := e.TargetSHA256
		if len(shortHash) > 12 {
			shortHash = shortHash[:12] + "…"
		}
		var rules []string
		for _, r := range e.Risks {
			rules = append(rules, r.RuleID)
		}
		fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s | %s |\n",
			sev,
			mdCell(e.Category),
			mdCell(e.Name),
			mdCell(e.Location),
			mdCell(e.Command),
			mdCell(shortHash),
			mdCell(strings.Join(rules, ", ")),
		)
	}
	return nil
}

func renderDiffTerminal(w io.Writer, dr *model.DiffReport, color bool) error {
	fmt.Fprintf(w, "%s bootdiff diff: %s -> %s\n",
		colorize(ansiBold, "==>", color),
		snapshotDesc(dr.BeforeLabel, dr.BeforeTime.Format("2006-01-02 15:04:05")),
		snapshotDesc(dr.AfterLabel, dr.AfterTime.Format("2006-01-02 15:04:05")),
	)
	fmt.Fprintf(w, "    summary: %s  %s  %s  total=%d\n",
		colorize(ansiGreen, fmt.Sprintf("+%d added", dr.Summary.Added), color),
		colorize(ansiRed, fmt.Sprintf("-%d removed", dr.Summary.Removed), color),
		colorize(ansiYellow, fmt.Sprintf("~%d modified", dr.Summary.Modified), color),
		dr.Summary.Total,
	)
	for _, warn := range dr.Warnings {
		fmt.Fprintf(w, "%s %s\n", colorize(ansiYellow, "[WARN]", color), warn)
	}
	if len(dr.Items) == 0 {
		fmt.Fprintln(w, "No persistence changes detected.")
		return nil
	}
	fmt.Fprintln(w)
	for _, item := range dr.Items {
		switch item.Type {
		case model.ChangeAdded:
			e := item.After
			fmt.Fprintf(w, "%s [%s] %s (%s)\n", colorize(ansiGreen, "[+ADDED]", color), e.Category, e.Name, e.Location)
			fmt.Fprintf(w, "    command: %s\n", e.Command)
			if e.TargetSHA256 != "" {
				fmt.Fprintf(w, "    sha256:  %s\n", e.TargetSHA256)
			}
			for _, r := range e.Risks {
				fmt.Fprintf(w, "    %s %s: %s\n", colorize(severityColor(r.Severity), "!"+string(r.Severity), color), r.RuleID, r.Message)
			}
		case model.ChangeRemoved:
			e := item.Before
			fmt.Fprintf(w, "%s [%s] %s (%s)\n", colorize(ansiRed, "[-REMOVED]", color), e.Category, e.Name, e.Location)
			fmt.Fprintf(w, "    command: %s\n", e.Command)
		case model.ChangeModified:
			e := item.After
			fmt.Fprintf(w, "%s [%s] %s (%s)\n", colorize(ansiYellow, "[~MODIFIED]", color), e.Category, e.Name, e.Location)
			for _, ch := range item.Changes {
				fmt.Fprintf(w, "    %s:\n", ch.Field)
				fmt.Fprintf(w, "      - %s\n", ch.Before)
				fmt.Fprintf(w, "      + %s\n", ch.After)
			}
		}
	}
	return nil
}

func renderDiffMarkdown(w io.Writer, dr *model.DiffReport) error {
	fmt.Fprintf(w, "# bootdiff Diff Report\n\n")
	fmt.Fprintf(w, "- **Before**: %s\n", snapshotDesc(dr.BeforeLabel, dr.BeforeTime.Format("2006-01-02T15:04:05Z07:00")))
	fmt.Fprintf(w, "- **After**: %s\n", snapshotDesc(dr.AfterLabel, dr.AfterTime.Format("2006-01-02T15:04:05Z07:00")))
	fmt.Fprintf(w, "- **Summary**: +%d added, -%d removed, ~%d modified (total=%d)\n\n",
		dr.Summary.Added, dr.Summary.Removed, dr.Summary.Modified, dr.Summary.Total)
	if len(dr.Warnings) > 0 {
		fmt.Fprintf(w, "## Warnings\n\n")
		for _, warn := range dr.Warnings {
			fmt.Fprintf(w, "- %s\n", warn)
		}
		fmt.Fprintln(w)
	}
	if len(dr.Items) == 0 {
		fmt.Fprintf(w, "No persistence changes detected.\n")
		return nil
	}
	fmt.Fprintf(w, "| Change | Category | Name | Location | Details |\n")
	fmt.Fprintf(w, "|---|---|---|---|---|\n")
	for _, item := range dr.Items {
		e := item.After
		if e == nil {
			e = item.Before
		}
		var detail string
		switch item.Type {
		case model.ChangeAdded:
			detail = "cmd: " + e.Command
		case model.ChangeRemoved:
			detail = "removed cmd: " + e.Command
		case model.ChangeModified:
			parts := make([]string, 0, len(item.Changes))
			for _, ch := range item.Changes {
				parts = append(parts, fmt.Sprintf("%s: %s -> %s", ch.Field, ch.Before, ch.After))
			}
			detail = strings.Join(parts, "; ")
		}
		fmt.Fprintf(w, "| %s | %s | %s | %s | %s |\n",
			item.Type, mdCell(e.Category), mdCell(e.Name), mdCell(e.Location), mdCell(detail))
	}
	return nil
}

func countRisks(entries []model.Entry) (high, med, info int) {
	for _, e := range entries {
		for _, r := range e.Risks {
			switch r.Severity {
			case model.SeverityHigh:
				high++
			case model.SeverityMedium:
				med++
			case model.SeverityInfo:
				info++
			}
		}
	}
	return
}

func snapshotDesc(label, ts string) string {
	if label != "" {
		return fmt.Sprintf("%s (%s)", label, ts)
	}
	return ts
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	return s
}
