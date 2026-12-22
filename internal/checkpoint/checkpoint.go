package checkpoint

import (
	"bufio"
	"os"
	"strings"
	"sync"
)

// Checkpoint records completed hosts so a run can resume without rescanning.
type Checkpoint struct {
	mu    sync.Mutex
	path  string
	done  map[string]bool
}

func Open(path string) (*Checkpoint, error) {
	cp := &Checkpoint{path: path, done: map[string]bool{}}
	if path == "" {
		return cp, nil // disabled
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cp, nil
		}
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		cp.done[strings.TrimSpace(sc.Text())] = true
	}
	return cp, sc.Err()
}

func (c *Checkpoint) Done(host string) bool {
	if c == nil || c.path == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.done[host]
}

func (c *Checkpoint) Mark(host string) {
	if c == nil || c.path == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done[host] {
		return
	}
	c.done[host] = true
	f, err := os.OpenFile(c.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	_, _ = f.WriteString(host + "\n")
	_ = f.Close()
}