package ratelimit

import (
	"sync"
	"time"
)

type Limiter struct {
	mu       sync.Mutex
	perHost  map[string]chan struct{}
	hostConc int
	jitter   time.Duration
}

func New(hostConc int) *Limiter {
	if hostConc <= 0 {
		hostConc = 4
	}
	return &Limiter{perHost: map[string]chan struct{}{}, hostConc: hostConc}
}

func (l *Limiter) Acquire(host string) func() {
	l.mu.Lock()
	ch, ok := l.perHost[host]
	if !ok {
		ch = make(chan struct{}, l.hostConc)
		l.perHost[host] = ch
	}
	l.mu.Unlock()
	ch <- struct{}{}
	return func() { <-ch }
}
