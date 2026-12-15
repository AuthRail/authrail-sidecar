package sidecar

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

const maxTrajectoryCounter uint64 = 9007199254740991

type managedTrajectoryHook struct {
	Sequence           uint64 `json:"sequence"`
	RequestID          string `json:"requestId"`
	ActionKey          string `json:"actionKey"`
	OperationVersionID string `json:"operationVersionId"`
	CallSHA256         string `json:"callSha256"`
	ResultSHA256       string `json:"resultSha256,omitempty"`
}

type trajectoryAdmission struct {
	PrincipalID  string `json:"principalId"`
	SessionID    string `json:"sessionId"`
	Generation   uint64 `json:"generation"`
	NextSequence uint64 `json:"nextSequence"`
}

// TrajectorySessionHandler owns local session lifecycle; retirement never acknowledges
// reports, reconciles an effect or supplies permission to run a business operation.
func TrajectorySessionHandler(s *Synchronizer, adapterToken string, retire bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		supplied := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if len(r.Header.Values("Authorization")) != 1 || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || subtle.ConstantTimeCompare([]byte(supplied), []byte(adapterToken)) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		defer r.Body.Close()
		var input struct {
			PrincipalID string  `json:"principalId"`
			SessionID   string  `json:"sessionId"`
			Generation  *uint64 `json:"generation,omitempty"`
		}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var trailing any
		if decoder.Decode(&input) != nil || decoder.Decode(&trailing) != io.EOF || !identityRefPattern.MatchString(input.PrincipalID) || !identityRefPattern.MatchString(input.SessionID) || (retire && (input.Generation == nil || *input.Generation == 0 || *input.Generation > maxTrajectoryCounter)) || (!retire && input.Generation != nil) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.trajectoryMu.Lock()
		defer s.trajectoryMu.Unlock()
		if s.loadTrajectoryLedgerLocked() != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		index := s.trajectorySessionLocked(input.PrincipalID, input.SessionID)
		next := s.trajectoryState
		next.Sessions = append([]trajectorySession{}, next.Sessions...)
		if retire {
			generation := *input.Generation
			if index >= 0 && next.Sessions[index].Generation == generation {
				next.FormatVersion = 2
				next.Sessions = append(next.Sessions[:index], next.Sessions[index+1:]...)
				if s.saveTrajectoryLedgerLocked(next) != nil {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
			} else if generation == 0 || generation > next.HighWatermark || (index >= 0 && next.Sessions[index].Generation < generation) {
				w.WriteHeader(http.StatusConflict)
				return
			}
			// Repeating retirement of an older generation cannot retire its replacement.
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if index < 0 {
			if len(next.Sessions) >= maxTrajectorySessions || next.HighWatermark >= maxTrajectoryCounter {
				w.WriteHeader(http.StatusConflict)
				return
			}
			next.FormatVersion = 2
			next.HighWatermark++
			next.Sessions = append(next.Sessions, trajectorySession{PrincipalID: input.PrincipalID, SessionID: input.SessionID, Generation: next.HighWatermark, Reads: []string{}, Calls: []trajectoryReadResult{}, Results: []trajectoryReadResult{}})
			if s.saveTrajectoryLedgerLocked(next) != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			index = len(next.Sessions) - 1
		}
		session := next.Sessions[index]
		if session.Generation == 0 || session.Gap || session.IssuedSequence >= maxTrajectoryCounter {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(trajectoryAdmission{input.PrincipalID, input.SessionID, session.Generation, session.IssuedSequence + 1})
	})
}

func validateManagedTrajectorySession(state trajectoryLedger, session trajectorySession) error {
	invalid := errors.New("trajectory checkpoint is invalid")
	if state.FormatVersion == 1 && (state.HighWatermark != 0 || state.LegacyDisabled || session.Generation != 0) {
		return invalid
	}
	if session.Generation == 0 {
		if session.IssuedSequence != 0 || len(session.PendingHooks) != 0 || session.Checkpoint != nil {
			return invalid
		}
		return nil
	}
	if session.StartRequestID != "" || session.Generation > state.HighWatermark || session.IssuedSequence > maxTrajectoryCounter || len(session.PendingHooks) > maxTrajectoryResults {
		return invalid
	}
	seen := map[uint64]bool{}
	for _, hook := range session.PendingHooks {
		if !validManagedHook(hook, session.IssuedSequence) || hook.ResultSHA256 != "" || seen[hook.Sequence] {
			return invalid
		}
		seen[hook.Sequence] = true
	}
	if session.Checkpoint != nil && (!validManagedHook(*session.Checkpoint, session.IssuedSequence) || !guardDigest.MatchString(session.Checkpoint.ResultSHA256) || seen[session.Checkpoint.Sequence]) {
		return invalid
	}
	return nil
}

func validManagedHook(hook managedTrajectoryHook, issued uint64) bool {
	return hook.Sequence > 0 && hook.Sequence <= issued && uuidPattern.MatchString(hook.RequestID) && actionKeyPattern.MatchString(hook.ActionKey) && uuidPattern.MatchString(hook.OperationVersionID) && guardDigest.MatchString(hook.CallSHA256)
}

func managedHookDigest(request EvaluationRequest) (string, error) {
	data, err := observeInputBytes(request)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}

func (s *Synchronizer) verifyManagedTrajectoryLocked(request *EvaluationRequest, actionKey string) error {
	snapshot := request.Trajectory
	index := s.trajectorySessionLocked(request.Attribution.PrincipalID, request.Attribution.SessionID)
	if index < 0 {
		return errors.New("trajectory generation is retired or unknown")
	}
	session := s.trajectoryState.Sessions[index]
	if session.Generation != snapshot.Generation || session.Gap {
		return errors.New("trajectory generation is unavailable")
	}
	call := *request
	call.Phase = "tool_call"
	digest, err := managedHookDigest(call)
	if err != nil {
		return err
	}
	matches := func(hook managedTrajectoryHook) bool {
		return hook.Sequence == snapshot.Sequence && hook.RequestID == request.RequestID && hook.ActionKey == actionKey && hook.OperationVersionID == request.OperationVersionID && hook.CallSHA256 == digest
	}
	for _, hook := range session.PendingHooks {
		if hook.Sequence == snapshot.Sequence {
			if !matches(hook) {
				return errors.New("trajectory sequence replay changed")
			}
			snapshot.verified = true
			return nil
		}
	}
	if checkpoint := session.Checkpoint; checkpoint != nil && checkpoint.Sequence == snapshot.Sequence && request.Phase == "tool_result" {
		resultDigest, err := managedHookDigest(*request)
		if err != nil || !matches(*checkpoint) || checkpoint.ResultSHA256 != resultDigest {
			return errors.New("trajectory result replay changed")
		}
		snapshot.verified = true
		return nil
	}
	if request.Phase != "tool_call" || session.IssuedSequence >= maxTrajectoryCounter || snapshot.Sequence != session.IssuedSequence+1 || len(session.PendingHooks) >= maxTrajectoryResults {
		return errors.New("trajectory sequence is retired or unavailable")
	}
	if len(snapshot.PriorReadOperationVersionIDs) != len(session.Reads) {
		return errors.New("trajectory history is incomplete")
	}
	for i, version := range session.Reads {
		if snapshot.PriorReadOperationVersionIDs[i] != version {
			return errors.New("trajectory history is incomplete")
		}
	}
	next := s.trajectoryState
	next.Sessions = append([]trajectorySession{}, next.Sessions...)
	session.IssuedSequence = snapshot.Sequence
	session.PendingHooks = append(append([]managedTrajectoryHook{}, session.PendingHooks...), managedTrajectoryHook{Sequence: snapshot.Sequence, RequestID: request.RequestID, ActionKey: actionKey, OperationVersionID: request.OperationVersionID, CallSHA256: digest})
	next.Sessions[index] = session
	if err := s.saveTrajectoryLedgerLocked(next); err != nil {
		return err
	}
	snapshot.verified = true
	return nil
}

func (s *Synchronizer) recordTrajectoryResultLocked(request EvaluationRequest, actionKey string, evaluation Evaluation, retainedCertificateID ...string) error {
	if request.Trajectory == nil || request.Trajectory.Generation == 0 {
		return s.recordLegacyTrajectoryResultLocked(request, actionKey, evaluation, retainedCertificateID...)
	}
	index := s.trajectorySessionLocked(request.Attribution.PrincipalID, request.Attribution.SessionID)
	if index < 0 || s.trajectoryState.Sessions[index].Generation != request.Trajectory.Generation {
		return errors.New("trajectory generation is retired")
	}
	session := s.trajectoryState.Sessions[index]
	if request.Phase == "tool_result" && session.Checkpoint != nil && session.Checkpoint.Sequence == request.Trajectory.Sequence {
		return nil
	}
	if err := s.recordLegacyTrajectoryResultLocked(request, actionKey, evaluation, retainedCertificateID...); err != nil {
		return err
	}
	if request.Phase != "tool_result" || evaluation.Coverage != "evaluated" {
		return nil
	}
	session = s.trajectoryState.Sessions[index]
	next := s.trajectoryState
	next.Sessions = append([]trajectorySession{}, next.Sessions...)
	pending := make([]managedTrajectoryHook, 0, len(session.PendingHooks))
	for _, hook := range session.PendingHooks {
		if hook.Sequence != request.Trajectory.Sequence {
			pending = append(pending, hook)
			continue
		}
		digest, err := managedHookDigest(request)
		if err != nil {
			return err
		}
		hook.ResultSHA256 = digest
		if session.Checkpoint == nil || hook.Sequence > session.Checkpoint.Sequence {
			session.Checkpoint = &hook
		}
	}
	session.PendingHooks = pending
	calls := make([]trajectoryReadResult, 0, len(session.Calls))
	results := make([]trajectoryReadResult, 0, len(session.Results))
	for _, hook := range session.Calls {
		if hook.RequestID != request.RequestID {
			calls = append(calls, hook)
		}
	}
	for _, hook := range session.Results {
		if hook.RequestID != request.RequestID {
			results = append(results, hook)
		}
	}
	session.Calls, session.Results = calls, results
	next.Sessions[index] = session
	return s.saveTrajectoryLedgerLocked(next)
}

// TrajectoryLegacyMigrationHandler is a deliberate compatibility transition. Legacy
// sessions can only be freed after their protocol is durably disabled together.
func TrajectoryLegacyMigrationHandler(s *Synchronizer, adapterToken string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		supplied := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if len(r.Header.Values("Authorization")) != 1 || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || subtle.ConstantTimeCompare([]byte(supplied), []byte(adapterToken)) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		defer r.Body.Close()
		var input struct {
			DisableLegacy bool `json:"disableLegacy"`
		}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var trailing any
		if decoder.Decode(&input) != nil || decoder.Decode(&trailing) != io.EOF || !input.DisableLegacy {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.trajectoryMu.Lock()
		defer s.trajectoryMu.Unlock()
		if s.loadTrajectoryLedgerLocked() != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		next := s.trajectoryState
		next.FormatVersion = 2
		next.LegacyDisabled = true
		next.Sessions = make([]trajectorySession, 0, len(s.trajectoryState.Sessions))
		retired := 0
		for _, session := range s.trajectoryState.Sessions {
			if session.Generation == 0 {
				retired++
			} else {
				next.Sessions = append(next.Sessions, session)
			}
		}
		if err := s.saveTrajectoryLedgerLocked(next); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			LegacyDisabled        bool `json:"legacyDisabled"`
			RetiredLegacySessions int  `json:"retiredLegacySessions"`
		}{true, retired})
	})
}
