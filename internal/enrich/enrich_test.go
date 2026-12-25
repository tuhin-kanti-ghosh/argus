package enrich

import "testing"

func TestMurmur3KnownVector(t *testing.T) {
	// Reference vector: murmur3_32("hello", 0) = 0x248bfa47
	got := Murmur3_32([]byte("hello"), 0)
	if got != 0x248bfa47 {
		t.Errorf("got %#x want 0x248bfa47", got)
	}
}

func TestVersionMatches(t *testing.T) {
	cases := []struct {
		constraint, version string
		want                bool
	}{
		{"<=0.3.7", "0.3.7", true},
		{"<=0.3.7", "0.4.0", false},
		{"<1.0.0", "0.9.9", true},
		{">=2.0", "2.1", true},
		{"0.1.0-2.0.0", "1.5.0", true},
		{"==1.0.0", "1.0.0", true},
	}
	for _, c := range cases {
		if got := versionMatches(c.constraint, c.version); got != c.want {
			t.Errorf("%s vs %s: got %v", c.constraint, c.version, got)
		}
	}
}
