package fingerprint

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"gopkg.in/yaml.v3"
)

// LoadDir loads all *.yaml/*.yml fingerprints from a directory (recursive).
func LoadDir(dir string) ([]*Fingerprint, error) {
	var out []*Fingerprint
	if dir == "" {
		return out, nil
	}
	info, err := os.Stat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("not a directory: %s", dir)
	}
	err = filepath.Walk(dir, func(path string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if fi.IsDir() {
			return nil
		}
		ext := filepath.Ext(path)
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		fps, err := loadFile(path)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, fps...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func loadFile(path string) ([]*Fingerprint, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	// support single doc or multi-doc
	var fps []*Fingerprint
	// try as list first
	var list []Fingerprint
	if err := yaml.Unmarshal(data, &list); err == nil && len(list) > 0 && list[0].ID != "" {
		for i := range list {
			fp := list[i]
			fp.Normalize()
			fps = append(fps, &fp)
		}
		return fps, nil
	}
	// single
	var fp Fingerprint
	if err := yaml.Unmarshal(data, &fp); err != nil {
		return nil, err
	}
	if fp.ID == "" {
		return nil, fmt.Errorf("missing id")
	}
	fp.Normalize()
	fps = append(fps, &fp)
	return fps, nil
}

// LoadDirs loads from multiple dirs, later overriding earlier by id.
func LoadDirs(dirs ...string) ([]*Fingerprint, error) {
	merged := map[string]*Fingerprint{}
	var order []string
	for _, d := range dirs {
		fps, err := LoadDir(d)
		if err != nil {
			return nil, err
		}
		for _, fp := range fps {
			if _, ok := merged[fp.ID]; !ok {
				order = append(order, fp.ID)
			}
			merged[fp.ID] = fp
		}
	}
	out := make([]*Fingerprint, 0, len(merged))
	for _, id := range order {
		out = append(out, merged[id])
	}
	return out, nil
}

// LoadBytes loads fingerprints from YAML bytes (for embedded defaults).
func LoadBytes(data []byte) ([]*Fingerprint, error) {
	var fp Fingerprint
	if err := yaml.Unmarshal(data, &fp); err != nil {
		return nil, err
	}
	if fp.ID != "" {
		fp.Normalize()
		return []*Fingerprint{&fp}, nil
	}
	var list []Fingerprint
	if err := yaml.Unmarshal(data, &list); err != nil {
		return nil, err
	}
	out := make([]*Fingerprint, 0, len(list))
	for i := range list {
		list[i].Normalize()
		out = append(out, &list[i])
	}
	return out, nil
}
