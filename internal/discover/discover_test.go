package discover

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFromCIDRSkipsNetworkAndBroadcast(t *testing.T) {
	ts := NewTargetSet()
	if err := FromCIDR(ts, "192.0.2.0/30", ""); err != nil {
		t.Fatal(err)
	}
	// /30 has 4 addresses: .0 (net), .1, .2, .3 (broadcast)
	if ts.Len() != 2 {
		t.Fatalf("got %d targets: %+v", ts.Len(), ts.Targets)
	}
}

func TestFromJSONArray(t *testing.T) {
	path := filepath.Join(t.TempDir(), "in.json")
	os.WriteFile(path, []byte(`["10.0.0.1","10.0.0.2","10.0.0.1"]`), 0644)
	ts := NewTargetSet()
	if err := FromJSON(ts, path); err != nil {
		t.Fatal(err)
	}
	if ts.Len() != 2 {
		t.Fatalf("dedup failed: %+v", ts.Targets)
	}
}
