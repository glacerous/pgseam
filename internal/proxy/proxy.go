package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glacerous/pgseam/internal/rules"
)

// Options configures a Proxy instance.
type Options struct {
	ListenAddr      string
	Upstream        UpstreamConfig
	Profile         rules.Profile
	PoolSize        int    // 0 = 1:1 pass-through; >0 = bounded backend pool
	ShuffleBackends bool   // swap backends on every ReadyForQuery('I'); implies PoolSize=2 if 0
	TLSMode         string // "reject" (default) or "mitm"
	TLSCert         string
	TLSKey          string
	OnFinding       func(rules.Finding)
	OnDiagnostic    func(string)
}

// Stats holds aggregate counts and findings collected by the proxy.
type Stats struct {
	Connections uint64
	Queries     uint64
	TLSRejects  uint64
	Findings    []rules.Finding
	Pins        []rules.PinInfo
}

// Proxy accepts PostgreSQL v3 client connections, forwards raw frames
// transparently to upstream, and records transaction-pooling violations.
type Proxy struct {
	ln         net.Listener
	opts       Options
	ctx        context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	nextID     atomic.Uint64
	connCount  atomic.Uint64
	qryCount   atomic.Uint64
	tlsRejects atomic.Uint64
	pool       *backendPool
	cancels    *cancelTable
	tlsCfg     *tls.Config

	mu       sync.Mutex
	closed   bool
	active   map[net.Conn]struct{}
	findings []rules.Finding
	pins     []rules.PinInfo
}

// Start binds ListenAddr and begins accepting connections in the background.
func Start(opts Options) (*Proxy, error) {
	if opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:0"
	}
	if opts.ShuffleBackends && opts.PoolSize <= 0 {
		opts.PoolSize = 2
	}
	if opts.PoolSize > 0 && !isLoopbackListenAddr(opts.ListenAddr) {
		return nil, fmt.Errorf("refusing pooled/shuffle mode on non-loopback address %q (proxy authenticates clients with trust locally)", opts.ListenAddr)
	}
	tlsMode := strings.ToLower(strings.TrimSpace(opts.TLSMode))
	if tlsMode == "" {
		tlsMode = "reject"
	}
	var tlsCfg *tls.Config
	var err error
	switch tlsMode {
	case "reject":
	case "mitm":
		tlsCfg, err = loadOrGenerateTLSConfig(opts.TLSCert, opts.TLSKey)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown --tls mode %q (valid: reject, mitm)", opts.TLSMode)
	}
	opts.TLSMode = tlsMode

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
		tlsCfg: tlsCfg,
		active: make(map[net.Conn]struct{}),
	}
	if opts.PoolSize > 0 {
		p.pool = newBackendPool(opts.Upstream, opts.PoolSize, opts.ShuffleBackends)
		p.cancels = newCancelTable()
	}
	p.wg.Add(1)
	go p.acceptLoop()
	return p, nil
}

// Addr returns the listener's bound host:port address.
func (p *Proxy) Addr() string {
	return p.ln.Addr().String()
}

// Stats returns a snapshot of connection counts, query counts, findings, and pin summaries.
func (p *Proxy) Stats() Stats {
	p.mu.Lock()
	cp := make([]rules.Finding, len(p.findings))
	copy(cp, p.findings)
	pins := make([]rules.PinInfo, len(p.pins))
	copy(pins, p.pins)
	p.mu.Unlock()
	return Stats{
		Connections: p.connCount.Load(),
		Queries:     p.qryCount.Load(),
		TLSRejects:  p.tlsRejects.Load(),
		Findings:    cp,
		Pins:        pins,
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
	if p.pool != nil {
		p.pool.closeAll()
	}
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

func (p *Proxy) recordPin(info *rules.PinInfo) {
	if info == nil {
		return
	}
	p.mu.Lock()
	p.pins = append(p.pins, *info)
	p.mu.Unlock()
}

func (p *Proxy) emitDiagnostic(msg string) {
	if p.opts.OnDiagnostic != nil {
		p.opts.OnDiagnostic(msg)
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
	rejectedTLS := false
	clientTLS := false
	for {
		code, raw, err := readStartupPacket(cr)
		if err != nil {
			if rejectedTLS && startupRaw == nil {
				p.emitDiagnostic(fmt.Sprintf("pgseam: error: client %s disconnected after TLS rejection (driver likely requires sslmode=require; re-run with --tls=mitm or sslmode=disable)", client.RemoteAddr()))
			}
			return
		}
		switch code {
		case sslRequestCode:
			if p.opts.TLSMode == "mitm" && p.tlsCfg != nil && !clientTLS {
				if _, err := client.Write([]byte{'S'}); err != nil {
					return
				}
				tc := tls.Server(client, p.tlsCfg)
				if err := tc.HandshakeContext(p.ctx); err != nil {
					p.emitDiagnostic(fmt.Sprintf("pgseam: error: client TLS MITM handshake failed from %s: %v", client.RemoteAddr(), err))
					_ = tc.Close()
					return
				}
				client = tc
				cr = bufio.NewReaderSize(client, 32*1024)
				clientTLS = true
				continue
			}
			p.tlsRejects.Add(1)
			rejectedTLS = true
			p.emitDiagnostic(fmt.Sprintf("pgseam: warning: client requested TLS (SSLRequest) from %s; replied 'N' (use --tls=mitm or sslmode=disable on loopback)", client.RemoteAddr()))
			if _, err := client.Write([]byte{'N'}); err != nil {
				return
			}
		case gssEncRequestCode:
			if _, err := client.Write([]byte{'N'}); err != nil {
				return
			}
		case cancelRequestCode:
			cancelRaw := raw
			if p.cancels != nil {
				if len(raw) < 12 {
					return
				}
				proxyPID := binary.BigEndian.Uint32(raw[8:12])
				realPID, realSecret, ok := p.cancels.lookup(proxyPID, raw[12:])
				if !ok {
					return
				}
				cancelRaw = buildCancelPacket(realPID, realSecret)
			}
			up, err := dialUpstream(p.ctx, p.opts.Upstream)
			if err != nil {
				return
			}
			p.trackConn(up)
			_, _ = up.Write(cancelRaw)
			p.untrackConn(up)
			_ = up.Close()
			return
		default:
			if code>>16 == 3 {
				if p.pool != nil && (code&0xffff) > 0 {
					if err := writeNegotiateProtocolVersion(client, 0); err != nil {
						return
					}
				}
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

	if p.pool != nil {
		params := parseStartupParams(startupRaw)
		if params["replication"] == "" {
			p.handleClientPooled(client, cr, params)
			return
		}
	}

	p.handleClientPassthrough(client, cr, startupRaw, clientTLS)
}

func (p *Proxy) handleClientPassthrough(client net.Conn, cr *bufio.Reader, startupRaw []byte, clientTLS bool) {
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

	state := newSessionState(p.opts.Profile)
	var stateMu sync.Mutex
	ready := false

	ur := bufio.NewReaderSize(upstream, 32*1024)

	var pairWG sync.WaitGroup
	pairWG.Add(2)

	// Client -> Upstream
	go func() {
		defer pairWG.Done()
		defer func() { _ = upstream.Close() }()
		var buf []byte
		for {
			msgType, nextBuf, err := forwardFrame(cr, upstream, buf, func(mt byte, payload []byte) {
				stateMu.Lock()
				if ready {
					state.OnClientMsg(mt, payload)
				}
				stateMu.Unlock()
			})
			buf = nextBuf
			if err != nil {
				if err != io.EOF {
					_ = client.Close()
				}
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
		var buf []byte
		for {
			stateMu.Lock()
			isReady := ready
			stateMu.Unlock()
			if !isReady && clientTLS {
				mt, payload, raw, err := readMessageReuse(ur, buf)
				if err != nil {
					return
				}
				buf = raw
				out := raw
				if mt == 'R' {
					out = stripSCRAMChannelBinding(raw)
				}
				if mt == 'Z' {
					stateMu.Lock()
					ready = true
					if len(payload) >= 1 {
						state.txByte = payload[0]
						state.tracker.SyncTxState(payload[0])
					}
					stateMu.Unlock()
				}
				if _, err := client.Write(out); err != nil {
					return
				}
				continue
			}

			_, nextBuf, err := forwardFrame(ur, client, buf, func(mt byte, payload []byte) {
				stateMu.Lock()
				if !ready {
					if mt == 'Z' {
						ready = true
						if len(payload) >= 1 {
							state.txByte = payload[0]
							state.tracker.SyncTxState(payload[0])
						}
					}
					stateMu.Unlock()
					return
				}
				fs, _ := state.OnBackendMsg(mt, payload)
				stateMu.Unlock()
				if len(fs) > 0 {
					p.recordFindings(connID, fs)
				}
			})
			buf = nextBuf
			if err != nil {
				return
			}
		}
	}()

	pairWG.Wait()
	stateMu.Lock()
	p.qryCount.Add(state.Queries())
	pinSnap := state.pin.Snapshot(connID, time.Now())
	stateMu.Unlock()
	p.recordPin(pinSnap)
}

type wireMsg struct {
	msgType byte
	payload []byte
	raw     []byte
	err     error
}

type leasedReader struct {
	ch   chan wireMsg
	next chan struct{}
	done chan struct{}
}

func startLeasedReader(br *bufio.Reader) *leasedReader {
	lr := &leasedReader{
		ch:   make(chan wireMsg),
		next: make(chan struct{}),
		done: make(chan struct{}),
	}
	go func() {
		defer close(lr.done)
		defer close(lr.ch)
		for {
			mt, payload, raw, err := readMessage(br)
			select {
			case lr.ch <- wireMsg{msgType: mt, payload: payload, raw: raw, err: err}:
			case <-lr.next:
				return
			}
			if err != nil {
				return
			}
			if _, ok := <-lr.next; !ok {
				return
			}
		}
	}()
	return lr
}

func (lr *leasedReader) stop() {
	close(lr.next)
	<-lr.done
}

func (lr *leasedReader) resume() {
	lr.next <- struct{}{}
}

func (p *Proxy) handleClientPooled(client net.Conn, cr *bufio.Reader, params map[string]string) {
	user := params["user"]
	if user == "" {
		user = p.opts.Upstream.User
	}
	db := params["database"]
	if db == "" {
		db = p.opts.Upstream.Database
	}
	if db == "" {
		db = user
	}
	opts := params["options"]
	if opts == "" {
		opts = p.opts.Upstream.Options
	}
	key := poolKey{user: user, database: db, options: opts}

	// Acquire an initial backend to authenticate and fetch ParameterStatus frames.
	initBC, err := p.pool.acquire(p.ctx, key, 0, params)
	if err != nil {
		_ = writeErrorResponse(client, "FATAL", "08006", err.Error())
		return
	}
	proxyPID, proxySecret := p.cancels.register()
	defer p.cancels.unregister(proxyPID)

	// Send client-side AuthOk, cached ParameterStatus, synthetic BackendKeyData, ReadyForQuery('I').
	var handshake []byte
	handshake = append(handshake, 'R', 0, 0, 0, 8, 0, 0, 0, 0)
	for _, pf := range initBC.startup.paramFrames {
		handshake = append(handshake, pf...)
	}
	handshake = append(handshake, buildBackendKeyDataFrame(proxyPID, proxySecret)...)
	handshake = append(handshake, 'Z', 0, 0, 0, 5, 'I')
	if _, err := client.Write(handshake); err != nil {
		p.pool.release(initBC, true)
		return
	}
	lastBackendID := initBC.id
	p.pool.release(initBC, true)

	connID := p.nextID.Add(1)
	p.connCount.Add(1)
	state := newSessionState(p.opts.Profile)
	defer func() {
		p.qryCount.Add(state.Queries())
		p.recordPin(state.pin.Snapshot(connID, time.Now()))
	}()

	clientCh := make(chan wireMsg)
	stopClient := make(chan struct{})
	defer close(stopClient)
	go func() {
		defer close(clientCh)
		for {
			mt, payload, raw, err := readMessage(cr)
			select {
			case clientCh <- wireMsg{msgType: mt, payload: payload, raw: raw, err: err}:
			case <-stopClient:
				return
			}
			if err != nil {
				return
			}
		}
	}()

	var bc *backendConn
	var lr *leasedReader

	releaseCurrent := func(healthy bool) {
		if bc == nil {
			return
		}
		if !healthy {
			_ = bc.conn.Close()
		}
		if lr != nil {
			lr.stop()
			lr = nil
		}
		p.cancels.unbind(proxyPID)
		if healthy {
			lastBackendID = bc.id
		}
		p.pool.release(bc, healthy)
		bc = nil
	}
	defer releaseCurrent(false)

	for {
		var backendCh <-chan wireMsg
		if lr != nil {
			backendCh = lr.ch
		}

		select {
		case msg, ok := <-clientCh:
			if !ok || msg.err != nil {
				if bc != nil {
					releaseCurrent(state.CanSwap())
				}
				return
			}
			if msg.msgType == 'X' {
				if bc != nil {
					releaseCurrent(state.CanSwap())
				}
				return
			}
			if bc == nil {
				acquired, err := p.pool.acquire(p.ctx, key, lastBackendID, params)
				if err != nil {
					_ = writeErrorResponse(client, "FATAL", "08006", err.Error())
					return
				}
				bc = acquired
				p.cancels.bind(proxyPID, bc.startup.pid, bc.startup.secret)
				state.SetBackend(bc.id)
				lr = startLeasedReader(bc.br)
			}
			state.OnClientMsg(msg.msgType, msg.payload)
			if _, err := bc.conn.Write(msg.raw); err != nil {
				releaseCurrent(false)
				_ = writeErrorResponse(client, "FATAL", "08006", "upstream write failed: "+err.Error())
				return
			}

		case bmsg, ok := <-backendCh:
			if !ok || bmsg.err != nil {
				releaseCurrent(false)
				return
			}
			if _, err := client.Write(bmsg.raw); err != nil {
				releaseCurrent(false)
				return
			}
			fs, sawReady := state.OnBackendMsg(bmsg.msgType, bmsg.payload)
			if len(fs) > 0 {
				p.recordFindings(connID, fs)
			}
			if sawReady && state.CanSwap() {
				releaseCurrent(true)
			} else {
				lr.resume()
			}
		}
	}
}
