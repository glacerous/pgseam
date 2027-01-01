package proxy

import (
	"github.com/glacerous/pgseam/internal/rules"
)

type opKind int

const (
	opSimpleQuery opKind = iota + 1
	opParse
	opBind
	opExecute
	opClose
	opDescribe
	opSync
	opOther
)

type inFlightOp struct {
	kind       opKind
	stmtName   string
	portalName string
	sql        string
	closeKind  byte
	backendID  uint64
}

// sessionState tracks PostgreSQL v3 extended-query pipelining, COPY mode,
// transaction status, and backend pinning strictly in backend execution order.
type sessionState struct {
	tracker       *rules.ConnTracker
	pin           *rules.PinTracker
	inFlight      []inFlightOp
	skipUntilSync bool
	copyMode      byte // 0, 'G' (CopyIn), 'H' (CopyOut), 'W' (CopyBoth)
	pinned        bool
	txByte        byte // 'I', 'T', 'E'
	backendID     uint64
	queries       uint64
}

func newSessionState(profile rules.Profile) *sessionState {
	return &sessionState{
		tracker: rules.NewConnTracker(profile),
		pin:     &rules.PinTracker{},
		txByte:  'I',
	}
}

// SetBackend records the currently attached upstream backend ID (0 in 1:1 mode).
func (s *sessionState) SetBackend(id uint64) {
	s.backendID = id
}

// CanSwap reports whether the backend may safely be returned to the pool right now.
func (s *sessionState) CanSwap() bool {
	return s.txByte == 'I' && s.copyMode == 0 && !s.pinned && len(s.inFlight) == 0
}

// IsPinned reports whether the session is permanently pinned (e.g. CopyBoth/replication).
func (s *sessionState) IsPinned() bool {
	return s.pinned
}

// Pin sets permanent session pinning (e.g. replication startup parameter).
func (s *sessionState) Pin() {
	s.pinned = true
}

// TxByte returns the last confirmed ReadyForQuery status byte ('I', 'T', 'E').
func (s *sessionState) TxByte() byte {
	return s.txByte
}

// InFlightLen returns the number of queued operations awaiting backend responses.
func (s *sessionState) InFlightLen() int {
	return len(s.inFlight)
}

// Queries returns the number of SimpleQuery/Parse operations processed.
func (s *sessionState) Queries() uint64 {
	return s.queries
}

// OnClientMsg enqueues client operations that produce backend responses.
// Flush ('H') produces no response and is intentionally not enqueued.
func (s *sessionState) OnClientMsg(msgType byte, payload []byte) {
	switch msgType {
	case 'Q':
		if sql, ok := parseSimpleQueryPayload(payload); ok {
			s.inFlight = append(s.inFlight, inFlightOp{
				kind:      opSimpleQuery,
				sql:       sql,
				backendID: s.backendID,
			})
		}
	case 'P':
		if name, sql, ok := parseParsePayload(payload); ok {
			s.inFlight = append(s.inFlight, inFlightOp{
				kind:      opParse,
				stmtName:  name,
				sql:       sql,
				backendID: s.backendID,
			})
		}
	case 'B':
		if portal, stmt, ok := parseBindPayload(payload); ok {
			s.inFlight = append(s.inFlight, inFlightOp{
				kind:       opBind,
				portalName: portal,
				stmtName:   stmt,
				backendID:  s.backendID,
			})
		}
	case 'E':
		if portal, ok := parseExecutePayload(payload); ok {
			s.inFlight = append(s.inFlight, inFlightOp{
				kind:       opExecute,
				portalName: portal,
				backendID:  s.backendID,
			})
		}
	case 'C':
		if kind, name, ok := parseClosePayload(payload); ok {
			s.inFlight = append(s.inFlight, inFlightOp{
				kind:       opClose,
				closeKind:  kind,
				stmtName:   name,
				portalName: name,
				backendID:  s.backendID,
			})
		}
	case 'D':
		s.inFlight = append(s.inFlight, inFlightOp{kind: opDescribe, backendID: s.backendID})
	case 'S':
		s.inFlight = append(s.inFlight, inFlightOp{kind: opSync, backendID: s.backendID})
	case 'F':
		s.inFlight = append(s.inFlight, inFlightOp{kind: opOther, backendID: s.backendID})
	}
}

// OnBackendMsg correlates backend responses with the inFlight FIFO queue,
// enforces Postgres's ErrorResponse skip-until-Sync semantics, tracks COPY mode,
// and returns any findings emitted for this message.
func (s *sessionState) OnBackendMsg(msgType byte, payload []byte) (findings []rules.Finding, sawReady bool) {
	switch msgType {
	case '1': // ParseComplete
		if op, ok := s.popFrontIf(opParse); ok {
			s.queries++
			s.pin.RecordQuery()
			findings = s.tracker.OnParse(op.stmtName, op.sql, op.backendID)
			s.pin.RecordFindings(findings)
		}
	case '2': // BindComplete
		if op, ok := s.popFrontIf(opBind); ok {
			findings = s.tracker.OnBind(op.portalName, op.stmtName, op.backendID)
			s.pin.RecordFindings(findings)
		}
	case '3': // CloseComplete
		if op, ok := s.popFrontIf(opClose); ok {
			s.tracker.OnClose(op.closeKind, op.stmtName)
		}
	case 't', 'T', 'n': // ParameterDescription / RowDescription / NoData
		if len(s.inFlight) > 0 && s.inFlight[0].kind == opDescribe {
			// Describe('S') sends ParameterDescription then RowDescription/NoData.
			// Keep consuming safely on RowDescription/NoData.
			if msgType == 'T' || msgType == 'n' {
				s.popFront()
			}
		}
	case 'C': // CommandComplete
		if s.copyMode == 'G' {
			s.copyMode = 0
		}
		if len(s.inFlight) > 0 && s.inFlight[0].kind == opExecute {
			op := s.popFront()
			s.pin.RecordQuery()
			findings = s.tracker.OnExecute(op.portalName)
			s.pin.RecordFindings(findings)
		}
	case 's': // PortalSuspended
		if op, ok := s.popFrontIf(opExecute); ok {
			s.pin.RecordQuery()
			findings = s.tracker.OnExecute(op.portalName)
			s.pin.RecordFindings(findings)
		}
	case 'I': // EmptyQueryResponse
		if len(s.inFlight) > 0 && s.inFlight[0].kind == opExecute {
			s.popFront()
		}
	case 'G': // CopyInResponse
		s.copyMode = 'G'
	case 'H': // CopyOutResponse
		s.copyMode = 'H'
	case 'W': // CopyBothResponse
		s.copyMode = 'W'
		s.pinned = true
	case 'c': // CopyDone (from backend in CopyOut/CopyBoth)
		if s.copyMode == 'H' || s.copyMode == 'W' {
			s.copyMode = 0
		}
	case 'E': // ErrorResponse
		if s.copyMode != 0 {
			s.copyMode = 0
		}
		if len(s.inFlight) > 0 {
			op := s.inFlight[0]
			switch op.kind {
			case opBind:
				// Emit cross-tx-bind even when PG rejects Bind with 26000.
				findings = s.tracker.OnBind(op.portalName, op.stmtName, op.backendID)
				s.pin.RecordFindings(findings)
				s.popFront()
				s.skipUntilSync = true
				s.dropUntilSync()
			case opParse:
				s.queries++
				s.pin.RecordQuery()
				findings = s.tracker.OnParse(op.stmtName, op.sql, op.backendID)
				s.pin.RecordFindings(findings)
				s.popFront()
				s.skipUntilSync = true
				s.dropUntilSync()
			case opSimpleQuery:
				s.queries++
				s.pin.RecordQuery()
				findings = s.tracker.OnSimpleQuery(op.sql)
				s.pin.RecordFindings(findings)
				// Keep opSimpleQuery at front until its trailing ReadyForQuery ('Z').
			default:
				s.popFront()
				if op.kind != opSync {
					s.skipUntilSync = true
					s.dropUntilSync()
				}
			}
		}
	case 'Z': // ReadyForQuery
		sawReady = true
		if len(s.inFlight) > 0 {
			op := s.inFlight[0]
			if op.kind == opSimpleQuery {
				s.queries++
				s.pin.RecordQuery()
				findings = s.tracker.OnSimpleQuery(op.sql)
				s.pin.RecordFindings(findings)
				s.popFront()
			} else if op.kind == opSync {
				s.popFront()
			}
		}
		s.skipUntilSync = false
		if len(payload) >= 1 {
			s.txByte = payload[0]
			s.tracker.SyncTxState(payload[0])
		}
	}
	return findings, sawReady
}

func (s *sessionState) popFront() inFlightOp {
	op := s.inFlight[0]
	s.inFlight = s.inFlight[1:]
	if len(s.inFlight) == 0 {
		s.inFlight = s.inFlight[:0]
	}
	return op
}

func (s *sessionState) popFrontIf(kind opKind) (inFlightOp, bool) {
	if len(s.inFlight) == 0 || s.inFlight[0].kind != kind {
		return inFlightOp{}, false
	}
	return s.popFront(), true
}

func (s *sessionState) dropUntilSync() {
	for len(s.inFlight) > 0 {
		if s.inFlight[0].kind == opSync || s.inFlight[0].kind == opSimpleQuery {
			return
		}
		s.popFront()
	}
}
