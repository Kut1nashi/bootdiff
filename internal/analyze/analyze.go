package analyze

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strings"

	"github.com/Kut1nashi/bootdiff/internal/model"
)

const maxHashBytes = 256 * 1024 * 1024 // 256 MiB safety cap per binary.

// Options configures entry enrichment and hashing.
type Options struct {
	ComputeHash bool
	ExpandEnv   func(string) string
}

type fileMeta struct {
	exists bool
	size   int64
	sha256 string
}

// AnalyzeEntries resolves target paths, caches file metadata/SHA-256 hashes,
// and attaches heuristic risk findings to every entry.
func AnalyzeEntries(entries []model.Entry, opts Options) {
	expandFn := opts.ExpandEnv
	if expandFn == nil {
		expandFn = func(s string) string { return s }
	}
	cache := make(map[string]fileMeta)

	for i := range entries {
		e := &entries[i]
		expanded := expandFn(e.Command)
		target := ResolveTargetPath(e.Command, expandFn, defaultFileExists)
		e.TargetPath = target

		if target != "" {
			key := strings.ToLower(target)
			meta, ok := cache[key]
			if !ok {
				meta = inspectFile(target, opts.ComputeHash)
				cache[key] = meta
			}
			e.TargetExists = meta.exists
			e.TargetSize = meta.size
			e.TargetSHA256 = meta.sha256
		}

		e.Risks = EvaluateRisks(e, expanded)
	}
}

func inspectFile(path string, computeHash bool) fileMeta {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return fileMeta{exists: false}
	}
	meta := fileMeta{
		exists: true,
		size:   info.Size(),
	}
	if !computeHash || info.Size() > maxHashBytes {
		return meta
	}
	f, err := os.Open(path)
	if err != nil {
		return meta
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return meta
	}
	meta.sha256 = hex.EncodeToString(h.Sum(nil))
	return meta
}
