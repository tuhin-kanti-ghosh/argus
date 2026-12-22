package evidence

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// Event types.
const (
	TypeRunStart   = "run-start"
	TypeRunEnd     = "run-end"
	TypeTarget     = "target"
	TypeProbe      = "probe"
	TypeVerdict    = "verdict"
	TypeFinding    = "finding"
	TypeHostDone   = "host-done"
)

type Event struct {
	Time    time.Time              `json:"time"`
	Type    string                 `json:"type"`
	Target  string                 `json:"target,omitempty"`
	Detail  map[string]interface{} `json:"detail,omitempty"`
}

// Log is an append-only JSONL evidence log. Every score must be
// reconstructable from it.
type Log struct {
	mu  sync.Mutex
	f   *os.File
	enc *json.Encoder
}

// Open opens (or creates, appending to) an evidence log file.
func Open(path string) (*Log, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil, err
	}
	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	return &Log{f: f, enc: enc}, nil
}

// Emit appends one event.
func (l *Log) Emit(typ, target string, detail map[string]interface{}) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_ = l.enc.Encode(Event{Time: time.Now().UTC(), Type: typ, Target: target, Detail: detail})
}

func (l *Log) Close() error {
	if l == nil {
		return nil
	}
	return l.f.Close()
}