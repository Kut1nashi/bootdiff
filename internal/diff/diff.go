package diff

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Kut1nashi/bootdiff/internal/model"
)

// Compare computes a deterministic diff between two snapshots.
func Compare(before, after *model.Snapshot) *model.DiffReport {
	report := &model.DiffReport{
		BeforeLabel: before.Label,
		BeforeTime:  before.CapturedAt,
		BeforeHost:  before.Hostname,
		AfterLabel:  after.Label,
		AfterTime:   after.CapturedAt,
		AfterHost:   after.Hostname,
		Items:       []model.DiffItem{},
	}

	bMap := make(map[string]model.Entry, len(before.Entries))
	for _, e := range before.Entries {
		bMap[e.Key()] = e
	}
	aMap := make(map[string]model.Entry, len(after.Entries))
	for _, e := range after.Entries {
		aMap[e.Key()] = e
	}

	seen := make(map[string]bool, len(bMap)+len(aMap))
	keys := make([]string, 0, len(bMap)+len(aMap))
	for k := range bMap {
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	for k := range aMap {
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)

	for _, k := range keys {
		bEntry, inBefore := bMap[k]
		aEntry, inAfter := aMap[k]

		switch {
		case !inBefore && inAfter:
			cp := aEntry
			report.Items = append(report.Items, model.DiffItem{
				Type:  model.ChangeAdded,
				Key:   k,
				After: &cp,
			})
			report.Summary.Added++
		case inBefore && !inAfter:
			cp := bEntry
			report.Items = append(report.Items, model.DiffItem{
				Type:   model.ChangeRemoved,
				Key:    k,
				Before: &cp,
			})
			report.Summary.Removed++
		default:
			changes := diffFields(bEntry, aEntry)
			if len(changes) > 0 {
				bcp := bEntry
				acp := aEntry
				report.Items = append(report.Items, model.DiffItem{
					Type:    model.ChangeModified,
					Key:     k,
					Before:  &bcp,
					After:   &acp,
					Changes: changes,
				})
				report.Summary.Modified++
			}
		}
	}

	report.Summary.Total = len(report.Items)
	propagateWarnings(report, before, after)
	return report
}

var knownCategories = map[string]bool{
	"run":      true,
	"winlogon": true,
	"ifeo":     true,
	"startup":  true,
	"services": true,
	"tasks":    true,
	"profiles": true,
}

func propagateWarnings(report *model.DiffReport, before, after *model.Snapshot) {
	catSet := make(map[string]bool)
	record := func(side string, warnings []string) {
		for _, w := range warnings {
			w = strings.TrimSpace(w)
			if w == "" {
				continue
			}
			report.Warnings = append(report.Warnings, fmt.Sprintf("%s snapshot warning: %s", side, w))
			if idx := strings.IndexByte(w, ':'); idx > 0 {
				prefix := strings.ToLower(strings.TrimSpace(w[:idx]))
				if knownCategories[prefix] {
					catSet[prefix] = true
				}
			}
		}
	}
	record("before", before.Warnings)
	record("after", after.Warnings)

	if len(catSet) > 0 {
		cats := make([]string, 0, len(catSet))
		for c := range catSet {
			cats = append(cats, c)
		}
		sort.Strings(cats)
		report.IncompleteCategories = cats
		report.Warnings = append(report.Warnings, fmt.Sprintf(
			"incomplete collection in category [%s]: REMOVED/ADDED changes in these categories may be unverified",
			strings.Join(cats, ", "),
		))
	}
}

func diffFields(b, a model.Entry) []model.FieldChange {
	var changes []model.FieldChange
	if b.Command != a.Command {
		changes = append(changes, model.FieldChange{Field: "Command", Before: b.Command, After: a.Command})
	}
	if !strings.EqualFold(b.TargetPath, a.TargetPath) {
		changes = append(changes, model.FieldChange{Field: "TargetPath", Before: b.TargetPath, After: a.TargetPath})
	}
	if !strings.EqualFold(b.TargetSHA256, a.TargetSHA256) {
		changes = append(changes, model.FieldChange{Field: "TargetSHA256", Before: b.TargetSHA256, After: a.TargetSHA256})
	}
	if b.Enabled != a.Enabled {
		changes = append(changes, model.FieldChange{
			Field:  "Enabled",
			Before: strconv.FormatBool(b.Enabled),
			After:  strconv.FormatBool(a.Enabled),
		})
	}
	bRisks := formatRisks(b.Risks)
	aRisks := formatRisks(a.Risks)
	if bRisks != aRisks {
		changes = append(changes, model.FieldChange{Field: "Risks", Before: bRisks, After: aRisks})
	}
	return changes
}

func formatRisks(risks []model.RiskFinding) string {
	if len(risks) == 0 {
		return ""
	}
	parts := make([]string, 0, len(risks))
	for _, r := range risks {
		parts = append(parts, fmt.Sprintf("%s(%s)", r.RuleID, r.Severity))
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

// HasHighRisk returns true if any added or modified item in the report contains a HIGH severity finding.
func HasHighRisk(report *model.DiffReport) bool {
	for _, item := range report.Items {
		if item.After != nil && item.After.MaxSeverity() == model.SeverityHigh {
			return true
		}
	}
	return false
}
