//go:build windows

package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kut1nashi/bootdiff/internal/model"
)

func collectStartupFolders() ([]model.Entry, []string) {
	dirs := []string{}
	if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
		dirs = append(dirs, filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"))
	}
	if progData := strings.TrimSpace(os.Getenv("PROGRAMDATA")); progData != "" {
		dirs = append(dirs, filepath.Join(progData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"))
	}

	var entries []model.Entry
	var warnings []string

	for _, dir := range dirs {
		items, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			warnings = append(warnings, fmt.Sprintf("startup: cannot read %s: %v", dir, err))
			continue
		}
		for _, item := range items {
			name := item.Name()
			if strings.EqualFold(name, "desktop.ini") {
				continue
			}
			if item.IsDir() {
				continue
			}
			fullPath := filepath.Join(dir, name)
			entries = append(entries, model.Entry{
				Category: CategoryStartup,
				Location: dir,
				Name:     name,
				Command:  fullPath,
				Enabled:  true,
			})
		}
	}
	return entries, warnings
}
