//go:build windows

package collect

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/Kut1nashi/bootdiff/internal/model"
)

type profileSpec struct {
	name string
	path string
}

func collectPowerShellProfiles() ([]model.Entry, []string) {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	progFiles := os.Getenv("ProgramFiles")
	if progFiles == "" {
		progFiles = `C:\Program Files`
	}
	userProfile := os.Getenv("USERPROFILE")
	docsDir := ""
	if userProfile != "" {
		docsDir = filepath.Join(userProfile, "Documents")
	}

	var specs []profileSpec
	// Windows PowerShell 5.1 standard 4 profiles.
	specs = append(specs,
		profileSpec{"PS5.1 AllUsersAllHosts", filepath.Join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "profile.ps1")},
		profileSpec{"PS5.1 AllUsersCurrentHost", filepath.Join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "Microsoft.PowerShell_profile.ps1")},
	)
	if docsDir != "" {
		specs = append(specs,
			profileSpec{"PS5.1 CurrentUserAllHosts", filepath.Join(docsDir, "WindowsPowerShell", "profile.ps1")},
			profileSpec{"PS5.1 CurrentUserCurrentHost", filepath.Join(docsDir, "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1")},
		)
	}
	// PowerShell 7+ standard 4 profiles.
	specs = append(specs,
		profileSpec{"PS7 AllUsersAllHosts", filepath.Join(progFiles, "PowerShell", "7", "profile.ps1")},
		profileSpec{"PS7 AllUsersCurrentHost", filepath.Join(progFiles, "PowerShell", "7", "Microsoft.PowerShell_profile.ps1")},
	)
	if docsDir != "" {
		specs = append(specs,
			profileSpec{"PS7 CurrentUserAllHosts", filepath.Join(docsDir, "PowerShell", "profile.ps1")},
			profileSpec{"PS7 CurrentUserCurrentHost", filepath.Join(docsDir, "PowerShell", "Microsoft.PowerShell_profile.ps1")},
		)
	}

	var entries []model.Entry
	seen := make(map[string]bool)
	for _, spec := range specs {
		norm := strings.ToLower(spec.path)
		if seen[norm] {
			continue
		}
		seen[norm] = true
		info, err := os.Stat(spec.path)
		if err != nil || info.IsDir() {
			continue
		}
		entries = append(entries, model.Entry{
			Category: CategoryProfiles,
			Location: filepath.Dir(spec.path),
			Name:     filepath.Base(spec.path) + " (" + spec.name + ")",
			Command:  spec.path,
			Enabled:  true,
		})
	}
	return entries, nil
}
