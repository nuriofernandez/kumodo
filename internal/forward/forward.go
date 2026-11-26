// Package forward implements userspace TCP/UDP port forwarding with a
// declarative Apply() API: pass the full desired set of forwards and the
// manager starts, stops or restarts listeners to match.
package forward

import (
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"wgforward/internal/shared"
)

// Spec describes one forward. Two specs are equal iff nothing needs restarting.
type Spec struct {
	ID     string
	Proto  string // tcp | udp | both
	Listen string // host:port
	Target string // host:port
}

type Manager struct {
	// Allow, if set, filters incoming clients by remote address.
	Allow       func(net.Addr) bool
	Logf        func(format string, args ...any)
	DialTimeout time.Duration
	UDPIdle     time.Duration

	mu   sync.Mutex
	fwds map[string]*forwarder
}

func NewManager() *Manager {
	return &Manager{
		Logf:        log.Printf,
		DialTimeout: 10 * time.Second,
		UDPIdle:     2 * time.Minute,
		fwds:        map[string]*forwarder{},
	}
}

// Apply makes the running forwards match specs. Forwards whose spec changed
// are restarted; forwards that previously failed to start are retried.
func (m *Manager) Apply(specs []Spec) {
	m.mu.Lock()
	defer m.mu.Unlock()
	want := make(map[string]Spec, len(specs))
	for _, s := range specs {
		want[s.ID] = s
	}
	for id, f := range m.fwds {
		s, ok := want[id]
		if !ok || s != f.spec || f.failed() {
			f.close()
			delete(m.fwds, id)
		}
	}
	for id, s := range want {
		if _, ok := m.fwds[id]; ok {
			continue
		}
		f := m.start(s)
		if err := f.getErr(); err != nil {
			m.Logf("forward %s (%s %s -> %s): %v", id, s.Proto, s.Listen, s.Target, err)
		} else {
			m.Logf("forward %s up: %s %s -> %s", id, s.Proto, s.Listen, s.Target)
		}
		m.fwds[id] = f
	}
}

func (m *Manager) Status() map[string]shared.RouteStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]shared.RouteStatus, len(m.fwds))
	for id, f := range m.fwds {
		st := shared.RouteStatus{ID: id, Stats: shared.Stats{
			Active: f.active.Load(), Total: f.total.Load(),
			BytesIn: f.in.Load(), BytesOut: f.out.Load(),
		}}
		if err := f.getErr(); err != nil {
			st.Error = err.Error()
		}
		out[id] = st
	}
	return out
}

func (m *Manager) Close() { m.Apply(nil) }

type forwarder struct {
	m         *Manager
	spec      Spec
	udpTarget *net.UDPAddr

	mu     sync.Mutex
	err    error
	closed bool
	ln     net.Listener
	pc     *net.UDPConn
	conns  map[io.Closer]struct{}

	active, total, in, out atomic.Int64
}

func (m *Manager) start(s Spec) *forwarder {
	f := &forwarder{m: m, spec: s, conns: map[io.Closer]struct{}{}}
	wantTCP := s.Proto == shared.ProtoTCP || s.Proto == shared.ProtoBoth
	wantUDP := s.Proto == shared.ProtoUDP || s.Proto == shared.ProtoBoth
	if !wantTCP && !wantUDP {
		f.err = errors.New("invalid protocol " + s.Proto)
		return f
	}
	if wantTCP {
		ln, err := net.Listen("tcp", s.Listen)
		if err != nil {
			f.err = err
			return f
		}
		f.ln = ln
	}
	if wantUDP {
		err := func() error {
			t, err := net.ResolveUDPAddr("udp", s.Target)
			if err != nil {
				return err
			}
			f.udpTarget = t
			la, err := net.ResolveUDPAddr("udp", s.Listen)
			if err != nil {
				return err
			}
			f.pc, err = net.ListenUDP("udp", la)
			return err
		}()
		if err != nil {
			if f.ln != nil {
				f.ln.Close()
				f.ln = nil
			}
			f.err = err
			return f
		}
	}
	if f.ln != nil {
		go f.serveTCP()
	}
	if f.pc != nil {
		go f.serveUDP()
	}
	return f
}

func (f *forwarder) getErr() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.err
}

func (f *forwarder) failed() bool { return f.getErr() != nil }

func (f *forwarder) fail(err error) {
	f.mu.Lock()
	if !f.closed && f.err == nil {
		f.err = err
	}
	f.mu.Unlock()
}

func (f *forwarder) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func (f *forwarder) track(c io.Closer) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return false
	}
	f.conns[c] = struct{}{}
	return true
}

func (f *forwarder) untrack(c io.Closer) {
	f.mu.Lock()
	delete(f.conns, c)
	f.mu.Unlock()
}

// close stops listeners and drops all active connections.
func (f *forwarder) close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return
	}
	f.closed = true
	if f.ln != nil {
		f.ln.Close()
	}
	if f.pc != nil {
		f.pc.Close()
	}
	for c := range f.conns {
		c.Close()
	}
}

func (f *forwarder) allowed(a net.Addr) bool {
	return f.m.Allow == nil || f.m.Allow(a)
}

// ---- TCP ----

func (f *forwarder) serveTCP() {
	backoff := 5 * time.Millisecond
	for {
		c, err := f.ln.Accept()
		if err != nil {
			if f.isClosed() {
				return
			}
			f.m.Logf("forward %s: accept: %v", f.spec.ID, err)
			time.Sleep(backoff)
			backoff = min(backoff*2, time.Second)
			continue
		}
		backoff = 5 * time.Millisecond
		if !f.allowed(c.RemoteAddr()) {
			f.m.Logf("forward %s: rejected connection from %s", f.spec.ID, c.RemoteAddr())
			c.Close()
			continue
		}
		go f.handleTCP(c)
	}
}

func (f *forwarder) handleTCP(c net.Conn) {
	defer c.Close()
	if !f.track(c) {
		return
	}
	defer f.untrack(c)

	up, err := net.DialTimeout("tcp", f.spec.Target, f.m.DialTimeout)
	if err != nil {
		f.m.Logf("forward %s: dial %s: %v", f.spec.ID, f.spec.Target, err)
		return
	}
	defer up.Close()
	if !f.track(up) {
		return
	}
	defer f.untrack(up)

	f.total.Add(1)
	f.active.Add(1)
	defer f.active.Add(-1)

	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn, n *atomic.Int64) {
		if err := copyCount(dst, src, n); err != nil {
			// Hard error on one side: tear down both directions.
			c.Close()
			up.Close()
		} else {
			closeWrite(dst)
		}
		done <- struct{}{}
	}
	go pipe(up, c, &f.in)
	go pipe(c, up, &f.out)
	<-done
	<-done
}

func copyCount(dst io.Writer, src io.Reader, n *atomic.Int64) error {
	buf := make([]byte, 32*1024)
	for {
		nr, er := src.Read(buf)
		if nr > 0 {
			nw, ew := dst.Write(buf[:nr])
			n.Add(int64(nw))
			if ew != nil {
				return ew
			}
		}
		if er != nil {
			if er == io.EOF {
				return nil
			}
			return er
		}
	}
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	} else {
		c.Close()
	}
}

// ---- UDP ----

type udpSession struct {
	up     *net.UDPConn
	client *net.UDPAddr
	last   atomic.Int64 // unix nanos of last activity
}

func (s *udpSession) touch() { s.last.Store(time.Now().UnixNano()) }

func (f *forwarder) serveUDP() {
	var smu sync.Mutex
	sessions := map[string]*udpSession{}
	buf := make([]byte, 64*1024)
	for {
		n, client, err := f.pc.ReadFromUDP(buf)
		if err != nil {
			if f.isClosed() {
				return
			}
			time.Sleep(20 * time.Millisecond)
			continue
		}
		if !f.allowed(client) {
			continue
		}
		key := client.String()
		smu.Lock()
		s := sessions[key]
		smu.Unlock()
		if s == nil {
			up, err := net.DialUDP("udp", nil, f.udpTarget)
			if err != nil {
				f.m.Logf("forward %s: udp dial %s: %v", f.spec.ID, f.udpTarget, err)
				continue
			}
			if !f.track(up) {
				up.Close()
				return
			}
			s = &udpSession{up: up, client: client}
			s.touch()
			smu.Lock()
			sessions[key] = s
			smu.Unlock()
			f.total.Add(1)
			f.active.Add(1)
			go func() {
				f.udpReplies(s)
				smu.Lock()
				delete(sessions, key)
				smu.Unlock()
				f.untrack(up)
				up.Close()
				f.active.Add(-1)
			}()
		}
		s.touch()
		if nw, err := s.up.Write(buf[:n]); err == nil {
			f.in.Add(int64(nw))
		}
	}
}

func (f *forwarder) udpReplies(s *udpSession) {
	buf := make([]byte, 64*1024)
	for {
		s.up.SetReadDeadline(time.Now().Add(f.m.UDPIdle))
		n, err := s.up.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() &&
				time.Since(time.Unix(0, s.last.Load())) < f.m.UDPIdle {
				continue // client still sending, upstream just quiet
			}
			return
		}
		s.touch()
		nw, err := f.pc.WriteToUDP(buf[:n], s.client)
		if err != nil {
			return
		}
		f.out.Add(int64(nw))
	}
}
