package proxy

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"
)

type startupResult struct {
	paramFrames [][]byte // raw ParameterStatus ('S') frames
	pid         uint32
	secret      []byte
}

func writeStartupMessage(w io.Writer, params map[string]string) error {
	var body bytes.Buffer
	var ver [4]byte
	binary.BigEndian.PutUint32(ver[:], protocolV3)
	body.Write(ver[:])
	for k, v := range params {
		if v == "" {
			continue
		}
		body.WriteString(k)
		body.WriteByte(0)
		body.WriteString(v)
		body.WriteByte(0)
	}
	body.WriteByte(0)

	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(4+body.Len()))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err := w.Write(body.Bytes())
	return err
}

func writePasswordMessage(w io.Writer, payload []byte) error {
	var hdr [5]byte
	hdr[0] = 'p'
	binary.BigEndian.PutUint32(hdr[1:5], uint32(4+len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func parseStartupParams(raw []byte) map[string]string {
	params := make(map[string]string)
	if len(raw) <= 8 {
		return params
	}
	b := raw[8:]
	for len(b) > 0 && b[0] != 0 {
		i := bytes.IndexByte(b, 0)
		if i < 0 {
			break
		}
		key := string(b[:i])
		b = b[i+1:]
		j := bytes.IndexByte(b, 0)
		if j < 0 {
			break
		}
		val := string(b[:j])
		b = b[j+1:]
		params[key] = val
	}
	return params
}

func pgMD5Password(user, password string, salt [4]byte) string {
	h1 := md5.Sum([]byte(password + user))
	inner := hex.EncodeToString(h1[:])
	h2Input := make([]byte, len(inner)+4)
	copy(h2Input, inner)
	copy(h2Input[len(inner):], salt[:])
	h2 := md5.Sum(h2Input)
	return "md5" + hex.EncodeToString(h2[:])
}

// authenticateUpstream sends StartupMessage and completes trust, cleartext,
// MD5, or SCRAM-SHA-256 authentication against a PostgreSQL backend.
func authenticateUpstream(r *bufio.Reader, w io.Writer, params map[string]string, user, password string) (startupResult, error) {
	if err := writeStartupMessage(w, params); err != nil {
		return startupResult{}, fmt.Errorf("write startup message: %w", err)
	}

	var res startupResult
	var scram *scramClient

	for {
		msgType, payload, raw, err := readMessage(r)
		if err != nil {
			return res, fmt.Errorf("read auth message: %w", err)
		}
		switch msgType {
		case 'R':
			if len(payload) < 4 {
				return res, fmt.Errorf("short authentication message (%d bytes)", len(payload))
			}
			authCode := binary.BigEndian.Uint32(payload[0:4])
			switch authCode {
			case 0: // AuthenticationOk
				// continue reading ParameterStatus / BackendKeyData until ReadyForQuery
			case 3: // AuthenticationCleartextPassword
				if password == "" {
					return res, fmt.Errorf("upstream requires cleartext password, but --upstream DSN has no password")
				}
				if err := writePasswordMessage(w, append([]byte(password), 0)); err != nil {
					return res, err
				}
			case 5: // AuthenticationMD5Password
				if password == "" {
					return res, fmt.Errorf("upstream requires MD5 password, but --upstream DSN has no password")
				}
				if len(payload) < 8 {
					return res, fmt.Errorf("short MD5 salt payload")
				}
				var salt [4]byte
				copy(salt[:], payload[4:8])
				digest := pgMD5Password(user, password, salt)
				if err := writePasswordMessage(w, append([]byte(digest), 0)); err != nil {
					return res, err
				}
			case 10: // AuthenticationSASL
				if password == "" {
					return res, fmt.Errorf("upstream requires SCRAM-SHA-256 password, but --upstream DSN has no password")
				}
				mechs := parseSASLMechs(payload[4:])
				if !hasString(mechs, "SCRAM-SHA-256") {
					return res, fmt.Errorf("upstream SASL mechanisms %v do not include SCRAM-SHA-256", mechs)
				}
				scram, err = newScramClient(password)
				if err != nil {
					return res, err
				}
				first := scram.clientFirst()
				var p bytes.Buffer
				p.WriteString("SCRAM-SHA-256")
				p.WriteByte(0)
				var l [4]byte
				binary.BigEndian.PutUint32(l[:], uint32(len(first)))
				p.Write(l[:])
				p.WriteString(first)
				if err := writePasswordMessage(w, p.Bytes()); err != nil {
					return res, err
				}
			case 11: // AuthenticationSASLContinue
				if scram == nil {
					return res, fmt.Errorf("unexpected AuthenticationSASLContinue")
				}
				final, err := scram.step(string(payload[4:]))
				if err != nil {
					return res, fmt.Errorf("SCRAM continue: %w", err)
				}
				if err := writePasswordMessage(w, []byte(final)); err != nil {
					return res, err
				}
			case 12: // AuthenticationSASLFinal
				if scram == nil {
					return res, fmt.Errorf("unexpected AuthenticationSASLFinal")
				}
				if err := scram.verifyFinal(string(payload[4:])); err != nil {
					return res, fmt.Errorf("SCRAM final: %w", err)
				}
			default:
				return res, fmt.Errorf("unsupported PostgreSQL auth code %d", authCode)
			}
		case 'S': // ParameterStatus
			cp := make([]byte, len(raw))
			copy(cp, raw)
			res.paramFrames = append(res.paramFrames, cp)
		case 'K': // BackendKeyData
			if len(payload) >= 4 {
				res.pid = binary.BigEndian.Uint32(payload[0:4])
				res.secret = make([]byte, len(payload)-4)
				copy(res.secret, payload[4:])
			}
		case 'N': // NoticeResponse
		case 'E': // ErrorResponse
			return res, fmt.Errorf("upstream startup error: %s", extractPGErrorMsg(payload))
		case 'Z': // ReadyForQuery
			return res, nil
		default:
			return res, fmt.Errorf("unexpected startup message %q", msgType)
		}
	}
}

func parseSASLMechs(b []byte) []string {
	var out []string
	for len(b) > 0 && b[0] != 0 {
		i := bytes.IndexByte(b, 0)
		if i < 0 {
			break
		}
		out = append(out, string(b[:i]))
		b = b[i+1:]
	}
	return out
}

func hasString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func extractPGErrorMsg(payload []byte) string {
	b := payload
	for len(b) > 0 && b[0] != 0 {
		kind := b[0]
		b = b[1:]
		i := bytes.IndexByte(b, 0)
		if i < 0 {
			break
		}
		val := string(b[:i])
		b = b[i+1:]
		if kind == 'M' {
			return val
		}
	}
	return "unknown error"
}

type scramClient struct {
	password        string
	clientNonce     string
	clientFirstBare string
	expectedSig     string
}

func newScramClient(password string) (*scramClient, error) {
	var raw [18]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	nonce := base64.StdEncoding.EncodeToString(raw[:])
	return &scramClient{
		password:        password,
		clientNonce:     nonce,
		clientFirstBare: "n=,r=" + nonce,
	}, nil
}

func (s *scramClient) clientFirst() string {
	return "n,," + s.clientFirstBare
}

func (s *scramClient) step(serverFirst string) (string, error) {
	kv := parseSCRAMAttrs(serverFirst)
	fullNonce := kv["r"]
	saltB64 := kv["s"]
	iterStr := kv["i"]
	if !strings.HasPrefix(fullNonce, s.clientNonce) {
		return "", fmt.Errorf("server nonce does not start with client nonce")
	}
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return "", fmt.Errorf("decode salt: %w", err)
	}
	iter, err := strconv.Atoi(iterStr)
	if err != nil || iter < 1 {
		return "", fmt.Errorf("invalid iteration count %q", iterStr)
	}

	saltedPassword, err := pbkdf2.Key(sha256.New, s.password, salt, iter, 32)
	if err != nil {
		return "", fmt.Errorf("pbkdf2: %w", err)
	}
	clientKey := hmacSHA256(saltedPassword, []byte("Client Key"))
	storedKey := sha256.Sum256(clientKey)

	clientFinalNoProof := "c=biws,r=" + fullNonce
	authMsg := s.clientFirstBare + "," + serverFirst + "," + clientFinalNoProof
	clientSig := hmacSHA256(storedKey[:], []byte(authMsg))
	proof := make([]byte, len(clientKey))
	for i := range clientKey {
		proof[i] = clientKey[i] ^ clientSig[i]
	}

	serverKey := hmacSHA256(saltedPassword, []byte("Server Key"))
	serverSig := hmacSHA256(serverKey, []byte(authMsg))
	s.expectedSig = base64.StdEncoding.EncodeToString(serverSig)

	return clientFinalNoProof + ",p=" + base64.StdEncoding.EncodeToString(proof), nil
}

func (s *scramClient) verifyFinal(serverFinal string) error {
	kv := parseSCRAMAttrs(serverFinal)
	if e, ok := kv["e"]; ok {
		return fmt.Errorf("server error: %s", e)
	}
	got := kv["v"]
	if !hmac.Equal([]byte(got), []byte(s.expectedSig)) {
		return fmt.Errorf("server signature mismatch")
	}
	return nil
}

func parseSCRAMAttrs(s string) map[string]string {
	out := make(map[string]string)
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(part, "=")
		if ok {
			out[k] = v
		}
	}
	return out
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}
