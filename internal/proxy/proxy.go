package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/glacerous/pgseam/internal/rules"
)

// Options configures a Proxy instance.
type Options struct {
	ListenAddr string
	Upstream   UpstreamConfig
	Profile    rules.Profile
	OnFinding  func(rules.Finding)
}

// Stats holds aggregate counts and findings collected by the proxy.
type Stats struct {
	Connections uint64
	Queries     uint64
	Findings    []rules.Finding
}

// Proxy accepts PostgreSQL v3 client connections, forwards raw frames
// transparently to upstream, and records transaction-pooling violations.
type Proxy struct {
	ln        net.Listener
	opts      Options
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	nextID    atomic.Uint64
	connCount atomic.Uint64
	qryCount  atomic.Uint64

	mu       sync.Mutex
	closed   bool
	active   map[net.Conn]struct{}
	findings []rules.Finding
}

// Start binds ListenAddr and begins accepting connections in the background.
func Start(opts Options) (*Proxy, error) {
	if opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", opts.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", opts.ListenAddr, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &Proxy{
		ln:     ln,
		opts:   opts,
		ctx:    ctx,
		cancel: cancel,
		active: make(map[net.Conn]struct{}),
	}
	p.wg.Add(1)
	go p.acceptLoop()
	return p, nil
}

// Addr returns the listener's bound host:port address.
func (p *Proxy) Addr() string {
	return p.ln.Addr().String()
}

// Stats returns a snapshot of connection counts, query counts, and findings.
func (p *Proxy) Stats() Stats {
	p.mu.Lock()
	cp := make([]rules.Finding, len(p.findings))
	copy(cp, p.findings)
	p.mu.Unlock()
	return Stats{
		Connections: p.connCount.Load(),
		Queries:     p.qryCount.Load(),
		Findings:    cp,
	}
}

// Close stops accepting new connections and waits for active sessions to finish
// until ctx expires, at which point remaining sockets are closed forcibly.
func (p *Proxy) Close(ctx context.Context) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.mu.Unlock()

	p.cancel()
	err := p.ln.Close()

	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return err
	case <-ctx.Done():
		p.mu.Lock()
		for c := range p.active {
			_ = c.Close()
		}
		p.mu.Unlock()
		<-done
		return err
	}
}

func (p *Proxy) trackConn(c net.Conn) {
	p.mu.Lock()
	p.active[c] = struct{}{}
	p.mu.Unlock()
}

func (p *Proxy) untrackConn(c net.Conn) {
	p.mu.Lock()
	delete(p.active, c)
	p.mu.Unlock()
}

func (p *Proxy) recordFindings(connID uint64, fs []rules.Finding) {
	if len(fs) == 0 {
		return
	}
	for i := range fs {
		fs[i].ConnID = connID
	}
	p.mu.Lock()
	p.findings = append(p.findings, fs...)
	p.mu.Unlock()
	if p.opts.OnFinding != nil {
		for _, f := range fs {
			p.opts.OnFinding(f)
		}
	}
}

func (p *Proxy) acceptLoop() {
	defer p.wg.Done()
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		p.wg.Add(1)
		go p.handleClient(conn)
	}
}

func (p *Proxy) handleClient(client net.Conn) {
	defer p.wg.Done()
	p.trackConn(client)
	defer func() {
		p.untrackConn(client)
		_ = client.Close()
	}()

	cr := bufio.NewReaderSize(client, 32*1024)

	var startupRaw []byte
	for {
		code, raw, err := readStartupPacket(cr)
		if err != nil {
			return
		}
		switch code {
		case sslRequestCode, gssEncRequestCode:
			if _, err := client.Write([]byte{'N'}); err != nil {
				return
			}
		case cancelRequestCode:
			up, err := dialUpstream(p.ctx, p.opts.Upstream)
			if err != nil {
				return
			}
			p.trackConn(up)
			_, _ = up.Write(raw)
			p.untrackConn(up)
			_ = up.Close()
			return
		default:
			if code>>16 == 3 {
				startupRaw = raw
			} else {
				_ = writeErrorResponse(client, "FATAL", "0A000", fmt.Sprintf("unsupported protocol code %d", code))
				return
			}
		}
		if startupRaw != nil {
			break
		}
	}

	upstream, err := dialUpstream(p.ctx, p.opts.Upstream)
	if err != nil {
		_ = writeErrorResponse(client, "FATAL", "08006", err.Error())
		return
	}
	p.trackConn(upstream)
	defer func() {
		p.untrackConn(upstream)
		_ = upstream.Close()
	}()

	if _, err := upstream.Write(startupRaw); err != nil {
		return
	}

	connID := p.nextID.Add(1)
	p.connCount.Add(1)

	tracker := rules.NewConnTracker(p.opts.Profile)
	var stateMu sync.Mutex
	ready := false

	ur := bufio.NewReaderSize(upstream, 32*1024)

	var pairWG sync.WaitGroup
	pairWG.Add(2)

	// Client -> Upstream
	go func() {
		defer pairWG.Done()
		defer func() { _ = upstream.Close() }()
		for {
			msgType, payload, raw, err := readMessage(cr)
			if err != nil {
				if err != io.EOF {
					_ = client.Close()
				}
				return
			}

			stateMu.Lock()
			isReady := ready
			if isReady {
				switch msgType {
				case 'Q':
					if sql, ok := parseSimpleQueryPayload(payload); ok {
						p.qryCount.Add(1)
						fs := tracker.OnSimpleQuery(sql)
						p.recordFindings(connID, fs)
					}
				case 'P':
					if name, sql, ok := parseParsePayload(payload); ok {
						p.qryCount.Add(1)
						fs := tracker.OnParse(name, sql, 0)
						p.recordFindings(connID, fs)
					}
				case 'C':
					if kind, name, ok := parseClosePayload(payload); ok {
						tracker.OnClose(kind, name)
					}
				}
			}
			stateMu.Unlock()

			if _, err := upstream.Write(raw); err != nil {
				return
			}
			if msgType == 'X' {
				if tc, ok := upstream.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				return
			}
		}
	}()

	// Upstream -> Client
	go func() {
		defer pairWG.Done()
		defer func() { _ = client.Close() }()
		for {
			msgType, payload, raw, err := readMessage(ur)
			if err != nil {
				return
			}

			if msgType == 'Z' && len(payload) >= 1 {
				stateMu.Lock()
				ready = true
				tracker.SyncTxState(payload[0])
				stateMu.Unlock()
			}

			if _, err := client.Write(raw); err != nil {
				return
			}
		}
	}()

	pairWG.Wait()
}
