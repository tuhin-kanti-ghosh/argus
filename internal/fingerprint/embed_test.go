package fingerprint

import "testing"

func TestLoadEmbedded(t *testing.T) {
	fps, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	if len(fps) < 10 {
		t.Fatalf("embedded count %d", len(fps))
	}
}
