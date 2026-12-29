package collect

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Kut1nashi/bootdiff/internal/model"
)

// Supported persistence categories.
const (
	CategoryRun      = "run"
	CategoryWinlogon = "winlogon"
	CategoryIFEO     = "ifeo"
	CategoryStartup  = "startup"
	CategoryServices = "services"
	CategoryTasks    = "tasks"
	CategoryProfiles = "profiles"
)

// AllCategories lists every supported collector category in display order.
var AllCategories = []string{
	CategoryRun,
	CategoryWinlogon,
	CategoryIFEO,
	CategoryStartup,
	CategoryServices,
	CategoryTasks,
	CategoryProfiles,
}

// Options configures which persistence surfaces to collect.
type Options struct {
	Categories            []string
	NoTasks               bool
	IncludeMicrosoftTasks bool
	AllServices           bool
	SkipMicrosoftServices bool
}

// Result contains the collected entries, active categories, and non-fatal warnings.
type Result struct {
	Entries    []model.Entry
	Categories []string
	Warnings   []string
}

// ParseCategories validates and normalizes a comma-separated category list.
func ParseCategories(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return append([]string(nil), AllCategories...), nil
	}
	valid := make(map[string]bool, len(AllCategories))
	for _, c := range AllCategories {
		valid[c] = true
	}
	seen := make(map[string]bool)
	var out []string
	for _, part := range strings.Split(raw, ",") {
		c := strings.ToLower(strings.TrimSpace(part))
		if c == "" {
			continue
		}
		if !valid[c] {
			return nil, fmt.Errorf("unknown category %q (valid: %s)", c, strings.Join(AllCategories, ", "))
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid categories specified")
	}
	return out, nil
}

// EffectiveCategories resolves the final ordered category set taking flags into account.
func EffectiveCategories(opts Options) []string {
	cats := opts.Categories
	if len(cats) == 0 {
		cats = AllCategories
	}
	var out []string
	for _, c := range cats {
		if opts.NoTasks && c == CategoryTasks {
			continue
		}
		out = append(out, c)
	}
	return out
}

// SortEntries orders entries deterministically for stable output and snapshots.
func SortEntries(entries []model.Entry) {
	sort.Slice(entries, func(i, j int) bool {
		ki := entries[i].Key()
		kj := entries[j].Key()
		if ki != kj {
			return ki < kj
		}
		return entries[i].Command < entries[j].Command
	})
}
