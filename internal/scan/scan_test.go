package scan

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestParsePortRange(t *testing.T) {
	ports, err := ParsePortRange("8000-8002,9000")
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 4 || ports[0] != 8000 || ports[3] != 9000 {
		t.Fatalf("got %v", ports)
	}
	// dedup
	ports, _ = ParsePortRange("80,80,443")
	if len(ports) != 2 {
		t.Fatalf("dedup failed: %v", ports)
	}
}

func TestScanHostFindsListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	res := ScanHost(context.Background(), "127.0.0.1", []int{port}, time.Second, 4)
	if len(res) != 1 || !res[0].Open {
		t.Fatalf("expected open: %+v", res)
	}
}
