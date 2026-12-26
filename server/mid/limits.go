package main

import (
	"bytes"
	"io"
	"sync"
	"time"

	"offline/wire"
)

// The relay can't count per address any more, so it is done here. In memory
// only, and an address is forgotten as soon as it limits nobody.

type bucket struct {
	rate, burst, tokens float64
	at                  time.Time
}

func (b *bucket) take(n float64) bool {
	now := time.Now()
	b.tokens = min(b.burst, b.tokens+now.Sub(b.at).Seconds()*b.rate)
	b.at = now
	if b.tokens < n {
		return false
	}
	b.tokens -= n
	return true
}

func (b *bucket) full() bool {
	return b.tokens+time.Since(b.at).Seconds()*b.rate >= b.burst
}

type perIP struct {
	conns                                   int
	opens, cells, calls, regs, others, bigs bucket
	bytes                                   bucket
}

type limits struct {
	sync.Mutex
	ips map[string]*perIP
}

const mostIPs = 200000

func newLimits() *limits { return &limits{ips: map[string]*perIP{}} }

func (l *limits) of(ip string) *perIP {
	p := l.ips[ip]
	if p == nil {
		if len(l.ips) >= mostIPs {
			return nil
		}
		now := time.Now()
		b := func(rate, burst float64) bucket { return bucket{rate: rate, burst: burst, tokens: burst, at: now} }
		p = &perIP{
			opens:  b(1, 60),
			cells:  b(400, 6000), // a photo is a few dozen, all at once
			calls:  b(20, 600),
			regs:   b(5.0/60, 10),
			others: b(1, 60),
			bigs:   b(20, 400),
			bytes:  b(20<<20, 1024<<20),
		}
		l.ips[ip] = p
	}
	return p
}

func (l *limits) open(ip string) bool {
	l.Lock()
	defer l.Unlock()
	p := l.of(ip)
	if p == nil || p.conns >= connsPerIP || !p.opens.take(1) {
		return false
	}
	p.conns++
	return true
}

func (l *limits) close(ip string) {
	l.Lock()
	defer l.Unlock()
	if p := l.ips[ip]; p != nil {
		p.conns--
	}
}

func (l *limits) cell(ip string, class byte) bool {
	l.Lock()
	defer l.Unlock()
	p := l.of(ip)
	if p == nil {
		return false
	}
	switch class {
	case wire.ClassRegister:
		return p.regs.take(1)
	case wire.ClassNow:
		return p.calls.take(1)
	}
	return p.cells.take(1)
}

func (l *limits) other(ip string) bool {
	l.Lock()
	defer l.Unlock()
	p := l.of(ip)
	return p != nil && p.others.take(1)
}

func (l *limits) big(ip string, n float64) bool {
	l.Lock()
	defer l.Unlock()
	p := l.of(ip)
	return p != nil && p.bigs.take(1) && p.bytes.take(n)
}

func (l *limits) bigOut(ip string, n float64) {
	l.Lock()
	defer l.Unlock()
	if p := l.of(ip); p != nil {
		p.bytes.take(n)
	}
}

func (l *limits) sweep() {
	l.Lock()
	defer l.Unlock()
	for ip, p := range l.ips {
		if p.conns == 0 && p.opens.full() && p.cells.full() && p.calls.full() && p.regs.full() && p.others.full() && p.bigs.full() && p.bytes.full() {
			delete(l.ips, ip)
		}
	}
}

func newReader(b []byte) io.Reader { return bytes.NewReader(b) }
