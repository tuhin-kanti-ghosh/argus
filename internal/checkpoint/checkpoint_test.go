package checkpoint

import (
	"path/filepath"
	"testing"
)

func TestCheckpoint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cp.txt")
	cp, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if cp.Done("a") {
		t.Fatal("should not be done")
	}
	cp.Mark("a")
	if !cp.Done("a") {
		t.Fatal("should be done")
	}
	cp2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cp2.Done("a") || cp2.Done("b") {
		t.Fatal("reload mismatch")
	}
}
