package model

import (
	"encoding/json"
	"os"
	"strings"
	"time"
)

// Severity represents the risk severity level of a finding.
type Severity string

const (
	SeverityInfo   Severity = "INFO"
	SeverityMedium Severity = "MEDIUM"
	SeverityHigh   Severity = "HIGH"
)

// SeverityRank maps a Severity to a comparable integer rank.
func SeverityRank(s Severity) int {
	switch strings.ToUpper(string(s)) {
	case string(SeverityHigh):
		return 3
	case string(SeverityMedium):
		return 2
	case string(SeverityInfo):
		return 1
	default:
		return 0
	}
}

// ParseSeverity parses a case-insensitive severity string.
func ParseSeverity(s string) (Severity, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "INFO":
		return SeverityInfo, true
	case "MEDIUM", "MED":
		return SeverityMedium, true
	case "HIGH":
		return SeverityHigh, true
	default:
		return "", false
	}
}

// RiskFinding represents a single heuristic finding attached to an Entry.
type RiskFinding struct {
	RuleID   string   `json:"rule_id"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
}

// Entry represents a single Windows persistence/autostart entry.
type Entry struct {
	Category     string        `json:"category"`
	Location     string        `json:"location"`
	Name         string        `json:"name"`
	Command      string        `json:"command"`
	DisplayName  string        `json:"display_name,omitempty"`
	ServiceType  uint32        `json:"service_type,omitempty"`
	Enabled      bool          `json:"enabled"`
	TargetPath   string        `json:"target_path,omitempty"`
	TargetExists bool          `json:"target_exists"`
	TargetSize   int64         `json:"target_size,omitempty"`
	TargetSHA256 string        `json:"target_sha256,omitempty"`
	Risks        []RiskFinding `json:"risks,omitempty"`
}

// Key returns the deterministic, case-insensitive identity key for diffing.
func (e Entry) Key() string {
	return strings.ToLower(strings.TrimSpace(e.Category)) + "|" +
		strings.ToLower(strings.TrimSpace(e.Location)) + "|" +
		strings.ToLower(strings.TrimSpace(e.Name))
}

// MaxSeverity returns the highest severity among the entry's risks, or empty string if none.
func (e Entry) MaxSeverity() Severity {
	var maxSev Severity
	maxRank := 0
	for _, r := range e.Risks {
		if rank := SeverityRank(r.Severity); rank > maxRank {
			maxRank = rank
			maxSev = r.Severity
		}
	}
	return maxSev
}

// Snapshot is a serializable point-in-time capture of persistence entries.
type Snapshot struct {
	SchemaVersion int       `json:"schema_version"`
	ToolVersion   string    `json:"tool_version"`
	Hostname      string    `json:"hostname"`
	Label         string    `json:"label,omitempty"`
	CapturedAt    time.Time `json:"captured_at"`
	Categories    []string  `json:"categories"`
	Hashed        bool      `json:"hashed"`
	Warnings      []string  `json:"warnings,omitempty"`
	Entries       []Entry   `json:"entries"`
}

// SaveSnapshot writes a snapshot to path as indented JSON.
func SaveSnapshot(path string, snap *Snapshot) error {
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o600)
}

// LoadSnapshot reads a snapshot JSON file from path.
func LoadSnapshot(path string) (*Snapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var snap Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, err
	}
	return &snap, nil
}

// ChangeType classifies a diff item.
type ChangeType string

const (
	ChangeAdded    ChangeType = "ADDED"
	ChangeRemoved  ChangeType = "REMOVED"
	ChangeModified ChangeType = "MODIFIED"
)

// FieldChange captures a before/after value for a modified field.
type FieldChange struct {
	Field  string `json:"field"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// DiffItem represents a single entry difference between two snapshots.
type DiffItem struct {
	Type    ChangeType    `json:"type"`
	Key     string        `json:"key"`
	Before  *Entry        `json:"before,omitempty"`
	After   *Entry        `json:"after,omitempty"`
	Changes []FieldChange `json:"changes,omitempty"`
}

// DiffSummary holds aggregate counts for a DiffReport.
type DiffSummary struct {
	Added    int `json:"added"`
	Removed  int `json:"removed"`
	Modified int `json:"modified"`
	Total    int `json:"total"`
}

// DiffReport is the full output of comparing two snapshots.
type DiffReport struct {
	BeforeLabel          string      `json:"before_label,omitempty"`
	BeforeTime           time.Time   `json:"before_time"`
	BeforeHost           string      `json:"before_host,omitempty"`
	AfterLabel           string      `json:"after_label,omitempty"`
	AfterTime            time.Time   `json:"after_time"`
	AfterHost            string      `json:"after_host,omitempty"`
	IncompleteCategories []string    `json:"incomplete_categories,omitempty"`
	Warnings             []string    `json:"warnings,omitempty"`
	Summary              DiffSummary `json:"summary"`
	Items                []DiffItem  `json:"items"`
}
