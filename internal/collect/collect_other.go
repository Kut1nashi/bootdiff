//go:build !windows

package collect

import (
	"fmt"
	"os"
	"strings"
)

// ExpandEnv falls back to basic os.Expand on non-Windows platforms.
func ExpandEnv(s string) string {
	return os.Expand(s, func(key string) string {
		if v, ok := os.LookupEnv(key); ok {
			return v
		}
		return "%" + key + "%"
	})
}

// Collect returns an error on non-Windows operating systems.
func Collect(_ Options) (*Result, error) {
	return nil, fmt.Errorf("bootdiff live collection is supported on Windows only")
}

// ParseSchtasksCSVStub prevents unused imports warning on non-Windows.
var _ = strings.TrimSpace
