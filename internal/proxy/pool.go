package proxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

type poolKey struct {
	user     string
	database string
	options  string
}

type backendConn struct {
	id      uint64
	key     poolKey
	conn    net.Conn
	br      *bufio.Reader
	startup startupResult
}

func (bc *backendConn) closeDirty() {
	_ = bc.conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	_, _ = bc.conn.Write([]byte{'X', 0, 0, 0, 4})
	_ = bc.conn.Close()
}

type backendPool struct {
	mu        sync.Mutex
	cond      *sync.Cond
	upstream  UpstreamConfig
	poolSize  int
	shuffle   bool
	nextID    uint64
	totalOpen map[poolKey]int
	idle      map[poolKey][]*backendConn
	closed    bool
}

func newBackendPool(upstream UpstreamConfig, poolSize int, shuffle bool) *backendPool {
	p := &backendPool{
		upstream:  upstream,
		poolSize:  poolSize,
		shuffle:   shuffle,
		totalOpen: make(map[poolKey]int),
		idle:      make(map[poolKey][]*backendConn),
	}
	p.cond = sync.NewCond(&p.mu)
	return p
}

func (p *backendPool) acquire(ctx context.Context, key poolKey, avoidID uint64, startupParams map[string]string) (*backendConn, error) {
	stop := context.AfterFunc(ctx, func() {
		p.mu.Lock()
		p.cond.Broadcast()
		p.mu.Unlock()
	})
	defer stop()

	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, fmt.Errorf("backend pool closed")
		}
		if err := ctx.Err(); err != nil {
			p.mu.Unlock()
			return nil, err
		}

		idleList := p.idle[key]
		// 1. Prefer an idle backend different from avoidID.
		if avoidID != 0 {
			for i, bc := range idleList {
				if bc.id != avoidID {
					p.idle[key] = removeAt(idleList, i)
					p.mu.Unlock()
					return bc, nil
				}
			}
			// 2. Under shuffle mode, proactively open up to poolSize so a single
			// client deterministically swaps across distinct backends.
			if p.shuffle && p.totalOpen[key] < p.poolSize {
				p.totalOpen[key]++
				p.nextID++
				id := p.nextID
				p.mu.Unlock()
				bc, err := p.dial(ctx, id, key, startupParams)
				if err != nil {
					p.mu.Lock()
					p.totalOpen[key]--
					p.cond.Broadcast()
					p.mu.Unlock()
					return nil, err
				}
				return bc, nil
			}
		}

		// 3. Take any idle backend (either avoidID == 0 or pool is saturated on avoidID).
		if len(idleList) > 0 {
			bc := idleList[0]
			p.idle[key] = idleList[1:]
			p.mu.Unlock()
			return bc, nil
		}

		// 4. Open a new backend if below poolSize.
		if p.totalOpen[key] < p.poolSize {
			p.totalOpen[key]++
			p.nextID++
			id := p.nextID
			p.mu.Unlock()
			bc, err := p.dial(ctx, id, key, startupParams)
			if err != nil {
				p.mu.Lock()
				p.totalOpen[key]--
				p.cond.Broadcast()
				p.mu.Unlock()
				return nil, err
			}
			return bc, nil
		}

		// 5. Pool saturated; wait for release or context cancellation.
		p.cond.Wait()
		p.mu.Unlock()
	}
}

func (p *backendPool) dial(ctx context.Context, id uint64, key poolKey, startupParams map[string]string) (*backendConn, error) {
	conn, err := dialUpstream(ctx, p.upstream)
	if err != nil {
		return nil, err
	}
	params := make(map[string]string, len(startupParams))
	for k, v := range startupParams {
		params[k] = v
	}
	if key.user != "" {
		params["user"] = key.user
	}
	if key.database != "" {
		params["database"] = key.database
	}
	if key.options != "" {
		params["options"] = key.options
	}
	br := bufio.NewReaderSize(conn, 32*1024)
	res, err := authenticateUpstream(br, conn, params, key.user, p.upstream.Password)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &backendConn{
		id:      id,
		key:     key,
		conn:    conn,
		br:      br,
		startup: res,
	}, nil
}

func (p *backendPool) release(bc *backendConn, healthy bool) {
	p.mu.Lock()
	if !healthy || p.closed {
		p.totalOpen[bc.key]--
		p.cond.Broadcast()
		p.mu.Unlock()
		bc.closeDirty()
		return
	}
	p.idle[bc.key] = append(p.idle[bc.key], bc)
	p.cond.Broadcast()
	p.mu.Unlock()
}

func (p *backendPool) closeAll() {
	p.mu.Lock()
	p.closed = true
	var toClose []*backendConn
	for k, list := range p.idle {
		toClose = append(toClose, list...)
		delete(p.idle, k)
	}
	p.cond.Broadcast()
	p.mu.Unlock()

	for _, bc := range toClose {
		bc.closeDirty()
	}
}

func removeAt(list []*backendConn, i int) []*backendConn {
	copy(list[i:], list[i+1:])
	list[len(list)-1] = nil
	return list[:len(list)-1]
}

type cancelEntry struct {
	secret     [4]byte
	realPID    uint32
	realSecret []byte
	active     bool
}

// cancelTable maps synthetic client BackendKeyData (pid, secret) pairs to
// the currently leased upstream backend's real cancellation key.
type cancelTable struct {
	mu      sync.Mutex
	nextPID uint32
	entries map[uint32]*cancelEntry
}

func newCancelTable() *cancelTable {
	return &cancelTable{
		nextPID: 1000,
		entries: make(map[uint32]*cancelEntry),
	}
}

func (t *cancelTable) register() (pid uint32, secret [4]byte) {
	_, _ = rand.Read(secret[:])
	t.mu.Lock()
	t.nextPID++
	pid = t.nextPID
	t.entries[pid] = &cancelEntry{secret: secret}
	t.mu.Unlock()
	return pid, secret
}

func (t *cancelTable) bind(proxyPID uint32, realPID uint32, realSecret []byte) {
	t.mu.Lock()
	if e, ok := t.entries[proxyPID]; ok {
		e.realPID = realPID
		e.realSecret = realSecret
		e.active = true
	}
	t.mu.Unlock()
}

func (t *cancelTable) unbind(proxyPID uint32) {
	t.mu.Lock()
	if e, ok := t.entries[proxyPID]; ok {
		e.realPID = 0
		e.realSecret = nil
		e.active = false
	}
	t.mu.Unlock()
}

func (t *cancelTable) unregister(proxyPID uint32) {
	t.mu.Lock()
	delete(t.entries, proxyPID)
	t.mu.Unlock()
}

func (t *cancelTable) lookup(proxyPID uint32, proxySecret []byte) (realPID uint32, realSecret []byte, ok bool) {
	if len(proxySecret) != 4 {
		return 0, nil, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	e, exists := t.entries[proxyPID]
	if !exists || !e.active || len(e.realSecret) == 0 {
		return 0, nil, false
	}
	for i := 0; i < 4; i++ {
		if e.secret[i] != proxySecret[i] {
			return 0, nil, false
		}
	}
	cp := make([]byte, len(e.realSecret))
	copy(cp, e.realSecret)
	return e.realPID, cp, true
}

func buildCancelPacket(pid uint32, secret []byte) []byte {
	n := 12 + len(secret)
	buf := make([]byte, n)
	binary.BigEndian.PutUint32(buf[0:4], uint32(n))
	binary.BigEndian.PutUint32(buf[4:8], cancelRequestCode)
	binary.BigEndian.PutUint32(buf[8:12], pid)
	copy(buf[12:], secret)
	return buf
}

func buildBackendKeyDataFrame(pid uint32, secret [4]byte) []byte {
	var buf [13]byte
	buf[0] = 'K'
	binary.BigEndian.PutUint32(buf[1:5], 12)
	binary.BigEndian.PutUint32(buf[5:9], pid)
	copy(buf[9:13], secret[:])
	return buf[:]
}

func isLoopbackListenAddr(addr string) bool {
	if addr == "" {
		return true
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
