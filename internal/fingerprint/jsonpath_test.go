package fingerprint

import (
	"encoding/json"
	"testing"
)

func TestJSONPathEval(t *testing.T) {
	var doc interface{}
	if err := json.Unmarshal([]byte(`{"object":"list","models":[{"name":"a"}],"data":[{"id":"m1","object":"model"}]}`), &doc); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		path string
		want bool
	}{
		{"object", true},
		{"models", true},
		{"models[0].name", true},
		{"data[0].id", true},
		{"data[1].id", false},
		{"missing", false},
		{"data[0].missing", false},
	}
	for _, c := range cases {
		_, ok := JSONPathEval(doc, c.path)
		if ok != c.want {
			t.Errorf("path %q: got %v want %v", c.path, ok, c.want)
		}
	}
	v, ok := JSONPathEval(doc, "data[0].id")
	if !ok || v != "m1" {
		t.Errorf("got %v %v", v, ok)
	}
}
