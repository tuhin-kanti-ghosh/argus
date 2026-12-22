package fingerprint

import (
	"embed"
	"io/fs"
)

//go:embed defaults
var defaultFS embed.FS

// LoadEmbedded loads fingerprints from embedded defaults.
func LoadEmbedded() ([]*Fingerprint, error) {
	var out []*Fingerprint
	err := fs.WalkDir(defaultFS, "defaults", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !(hasSuffix(path, ".yaml") || hasSuffix(path, ".yml")) {
			return nil
		}
		data, err := defaultFS.ReadFile(path)
		if err != nil {
			return err
		}
		fps, err := LoadBytes(data)
		if err != nil {
			return err
		}
		out = append(out, fps...)
		return nil
	})
	return out, err
}

func hasSuffix(s, suf string) bool {
	if len(s) < len(suf) {
		return false
	}
	return s[len(s)-len(suf):] == suf
}
