// Package proxy implements a lossless PostgreSQL v3 wire-protocol proxy
// that inspects client query traffic without modifying protocol framing.
package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"
)

const (
	sslRequestCode    uint32 = 80877103
	gssEncRequestCode uint32 = 80877104
	cancelRequestCode uint32 = 80877102
	protocolV3        uint32 = 196608

	maxStartupSize = 1 << 20  // 1 MiB
	maxFrameSize   = 64 << 20 // 64 MiB
)

// UpstreamConfig holds the TCP and TLS settings for the target Postgres server.
type UpstreamConfig struct {
	Host    string
	Port    string
	SSLMode string
}

func readStartupPacket(r io.Reader) (code uint32, raw []byte, err error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n < 8 || n > maxStartupSize {
		return 0, nil, fmt.Errorf("invalid startup packet length: %d", n)
	}
	raw = make([]byte, n)
	copy(raw[:4], lenBuf[:])
	if _, err := io.ReadFull(r, raw[4:]); err != nil {
		return 0, nil, err
	}
	code = binary.BigEndian.Uint32(raw[4:8])
	return code, raw, nil
}

func readMessage(r io.Reader) (msgType byte, payload []byte, raw []byte, err error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, nil, err
	}
	msgType = hdr[0]
	n := binary.BigEndian.Uint32(hdr[1:5])
	if n < 4 || n > maxFrameSize {
		return 0, nil, nil, fmt.Errorf("invalid message length %d for type %q", n, msgType)
	}
	raw = make([]byte, 1+int(n))
	copy(raw[:5], hdr[:])
	if n > 4 {
		if _, err := io.ReadFull(r, raw[5:]); err != nil {
			return 0, nil, nil, err
		}
	}
	return msgType, raw[5:], raw, nil
}

func parseParsePayload(payload []byte) (stmtName, query string, ok bool) {
	i := bytes.IndexByte(payload, 0)
	if i < 0 {
		return "", "", false
	}
	rest := payload[i+1:]
	j := bytes.IndexByte(rest, 0)
	if j < 0 {
		return "", "", false
	}
	return string(payload[:i]), string(rest[:j]), true
}

func parseClosePayload(payload []byte) (kind byte, name string, ok bool) {
	if len(payload) < 2 {
		return 0, "", false
	}
	kind = payload[0]
	rest := payload[1:]
	i := bytes.IndexByte(rest, 0)
	if i < 0 {
		return 0, "", false
	}
	return kind, string(rest[:i]), true
}

func parseSimpleQueryPayload(payload []byte) (query string, ok bool) {
	i := bytes.IndexByte(payload, 0)
	if i < 0 {
		return string(payload), true
	}
	return string(payload[:i]), true
}

func dialUpstream(ctx context.Context, cfg UpstreamConfig) (net.Conn, error) {
	addr := net.JoinHostPort(cfg.Host, cfg.Port)
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial upstream %s: %w", addr, err)
	}

	switch strings.ToLower(cfg.SSLMode) {
	case "require", "verify-ca", "verify-full":
		var req [8]byte
		binary.BigEndian.PutUint32(req[0:4], 8)
		binary.BigEndian.PutUint32(req[4:8], sslRequestCode)
		if _, err := conn.Write(req[:]); err != nil {
			conn.Close()
			return nil, fmt.Errorf("send upstream SSLRequest: %w", err)
		}
		var resp [1]byte
		if _, err := io.ReadFull(conn, resp[:]); err != nil {
			conn.Close()
			return nil, fmt.Errorf("read upstream SSLRequest reply: %w", err)
		}
		if resp[0] != 'S' {
			conn.Close()
			return nil, fmt.Errorf("upstream %s rejected SSL (reply %q)", addr, resp[0])
		}
		tlsCfg := &tls.Config{
			ServerName:         cfg.Host,
			InsecureSkipVerify: strings.EqualFold(cfg.SSLMode, "require"),
		}
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			tlsConn.Close()
			return nil, fmt.Errorf("upstream TLS handshake: %w", err)
		}
		return tlsConn, nil
	}

	return conn, nil
}

// ParseUpstreamDSN extracts host, port, and sslmode from a Postgres URI or keyword/value DSN.
func ParseUpstreamDSN(dsn string) (UpstreamConfig, error) {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return UpstreamConfig{}, fmt.Errorf("empty upstream DSN")
	}

	if isURIDSN(trimmed) {
		u, err := url.Parse(trimmed)
		if err != nil {
			return UpstreamConfig{}, fmt.Errorf("parse upstream DSN: %w", err)
		}
		host := u.Hostname()
		if host == "" {
			host = "127.0.0.1"
		}
		port := u.Port()
		if port == "" {
			port = "5432"
		}
		return UpstreamConfig{
			Host:    host,
			Port:    port,
			SSLMode: u.Query().Get("sslmode"),
		}, nil
	}

	pairs, err := parseKeywordDSN(trimmed)
	if err != nil {
		return UpstreamConfig{}, fmt.Errorf("parse upstream DSN: %w", err)
	}
	cfg := UpstreamConfig{Host: "127.0.0.1", Port: "5432"}
	for _, kv := range pairs {
		switch kv.key {
		case "host":
			if kv.val != "" {
				cfg.Host = kv.val
			}
		case "port":
			if kv.val != "" {
				cfg.Port = kv.val
			}
		case "sslmode":
			cfg.SSLMode = kv.val
		}
	}
	return cfg, nil
}

// RewriteDSN points a Postgres URI or keyword/value DSN at proxyAddr with sslmode=disable.
func RewriteDSN(upstreamDSN, proxyAddr string) (string, error) {
	pHost, pPort, err := net.SplitHostPort(proxyAddr)
	if err != nil {
		return "", fmt.Errorf("invalid proxy address %q: %w", proxyAddr, err)
	}

	trimmed := strings.TrimSpace(upstreamDSN)
	if isURIDSN(trimmed) {
		u, err := url.Parse(trimmed)
		if err != nil {
			return "", fmt.Errorf("parse upstream DSN: %w", err)
		}
		u.Host = net.JoinHostPort(pHost, pPort)
		q := u.Query()
		q.Set("sslmode", "disable")
		u.RawQuery = q.Encode()
		return u.String(), nil
	}

	pairs, err := parseKeywordDSN(trimmed)
	if err != nil {
		return "", fmt.Errorf("parse upstream DSN: %w", err)
	}
	setKV(&pairs, "host", pHost)
	setKV(&pairs, "port", pPort)
	setKV(&pairs, "sslmode", "disable")
	return formatKeywordDSN(pairs), nil
}

// RedactDSN strips password values from a Postgres URI or keyword/value DSN.
func RedactDSN(dsn string) string {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return ""
	}
	if isURIDSN(trimmed) {
		u, err := url.Parse(trimmed)
		if err != nil {
			return "<invalid-dsn>"
		}
		if u.User != nil {
			if _, hasPass := u.User.Password(); hasPass {
				u.User = url.UserPassword(u.User.Username(), "***")
			}
		}
		return u.String()
	}

	pairs, err := parseKeywordDSN(trimmed)
	if err != nil {
		return "<invalid-dsn>"
	}
	for i := range pairs {
		if pairs[i].key == "password" {
			pairs[i].val = "***"
		}
	}
	return formatKeywordDSN(pairs)
}

func isURIDSN(s string) bool {
	low := strings.ToLower(s)
	return strings.HasPrefix(low, "postgres://") || strings.HasPrefix(low, "postgresql://")
}

type dsnPair struct {
	key string
	val string
}

func parseKeywordDSN(s string) ([]dsnPair, error) {
	var pairs []dsnPair
	i := 0
	n := len(s)
	for i < n {
		for i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
			i++
		}
		if i >= n {
			break
		}
		kStart := i
		for i < n && s[i] != '=' && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		key := s[kStart:i]
		for i < n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= n || s[i] != '=' {
			return nil, fmt.Errorf("expected '=' after key %q", key)
		}
		i++ // skip '='
		for i < n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		var val string
		if i < n && s[i] == '\'' {
			i++
			var b strings.Builder
			for i < n {
				if s[i] == '\\' && i+1 < n {
					b.WriteByte(s[i+1])
					i += 2
					continue
				}
				if s[i] == '\'' {
					i++
					break
				}
				b.WriteByte(s[i])
				i++
			}
			val = b.String()
		} else {
			vStart := i
			for i < n && s[i] != ' ' && s[i] != '\t' && s[i] != '\n' && s[i] != '\r' {
				i++
			}
			val = s[vStart:i]
		}
		pairs = append(pairs, dsnPair{key: key, val: val})
	}
	return pairs, nil
}

func setKV(pairs *[]dsnPair, key, val string) {
	for i := range *pairs {
		if (*pairs)[i].key == key {
			(*pairs)[i].val = val
			return
		}
	}
	*pairs = append(*pairs, dsnPair{key: key, val: val})
}

func formatKeywordDSN(pairs []dsnPair) string {
	parts := make([]string, 0, len(pairs))
	for _, kv := range pairs {
		if strings.ContainsAny(kv.val, " \t\n\r'\\") || kv.val == "" {
			escaped := strings.ReplaceAll(kv.val, `\`, `\\`)
			escaped = strings.ReplaceAll(escaped, `'`, `\'`)
			parts = append(parts, kv.key+"='"+escaped+"'")
		} else {
			parts = append(parts, kv.key+"="+kv.val)
		}
	}
	return strings.Join(parts, " ")
}
