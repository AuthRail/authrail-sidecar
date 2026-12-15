package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func trajectoryLifecycleRequest(s *Synchronizer, path string, value any) *httptest.ResponseRecorder {
	body, _ := json.Marshal(value)
	request := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer lifecycle-adapter")
	response := httptest.NewRecorder()
	if path == "/trajectory/sessions/migrate-legacy" {
		TrajectoryLegacyMigrationHandler(s, "lifecycle-adapter").ServeHTTP(response, request)
	} else {
		TrajectorySessionHandler(s, "lifecycle-adapter", path == "/trajectory/sessions/retire").ServeHTTP(response, request)
	}
	return response
}

func admitTrajectoryFixture(t *testing.T, s *Synchronizer, principal, session string) trajectoryAdmission {
	t.Helper()
	response := trajectoryLifecycleRequest(s, "/trajectory/sessions", map[string]any{"principalId": principal, "sessionId": session})
	if response.Code != 200 {
		t.Fatalf("admission failed: %d", response.Code)
	}
	var admission trajectoryAdmission
	if json.Unmarshal(response.Body.Bytes(), &admission) != nil {
		t.Fatal("invalid admission")
	}
	return admission
}

func TestManagedTrajectoryRetirementCheckpointSurvivesRestartAndReusedName(t *testing.T) {
	s := ledgerSynchronizer(t)
	request := call(50)
	principal, name := request.Attribution.PrincipalID, request.Attribution.SessionID
	first := admitTrajectoryFixture(t, s, principal, name)
	// A lost admission response is recovered by inspecting the same active identity.
	if repeated := admitTrajectoryFixture(t, s, principal, name); repeated.Generation != first.Generation {
		t.Fatal("duplicate admission created a new generation")
	}
	request.OperationVersionID = ledgerReadVersionID
	request.Trajectory = &TrajectorySnapshot{SessionID: name, Generation: first.Generation, Sequence: 1, Complete: true, PriorReadOperationVersionIDs: []string{}}
	if result := ledgerDecision(t, s, request); result.Coverage != "evaluated" {
		t.Fatalf("managed call unavailable: %+v", result)
	}
	request.Phase = "tool_result"
	request.Result = json.RawMessage(`{"status":"found"}`)
	if result := ledgerDecision(t, s, request); result.Coverage != "evaluated" {
		t.Fatalf("managed result unavailable: %+v", result)
	}
	restarted := &Synchronizer{options: s.options, state: s.state}
	if result := ledgerDecision(t, restarted, request); result.Coverage != "evaluated" {
		t.Fatal("lost result acknowledgement was not replayable")
	}
	if len(restarted.trajectoryState.Sessions[0].Calls) != 0 || len(restarted.trajectoryState.Sessions[0].Results) != 0 || len(restarted.trajectoryState.Sessions[0].Reads) != 1 {
		t.Fatal("completed read did not compact into verified history")
	}
	retire := map[string]any{"principalId": principal, "sessionId": name, "generation": first.Generation}
	if response := trajectoryLifecycleRequest(restarted, "/trajectory/sessions/retire", retire); response.Code != 204 {
		t.Fatal("retirement failed")
	}
	restarted = &Synchronizer{options: s.options, state: s.state}
	second := admitTrajectoryFixture(t, restarted, principal, name)
	if second.Generation <= first.Generation {
		t.Fatal("retired generation reused after restart")
	}
	if response := trajectoryLifecycleRequest(restarted, "/trajectory/sessions/retire", retire); response.Code != 204 {
		t.Fatal("lost retirement response was not replayable")
	}
	if len(restarted.trajectoryState.Sessions) != 1 || restarted.trajectoryState.Sessions[0].Generation != second.Generation {
		t.Fatal("stale retirement closed replacement")
	}
	if err := restarted.markTrajectoryGapLocked(request); err == nil || restarted.trajectoryState.Sessions[0].Gap {
		t.Fatal("late old-generation gap report poisoned the replacement")
	}
	if result := ledgerDecision(t, restarted, request); result.Coverage != "unavailable" {
		t.Fatal("old generation reopened")
	}
	request.Phase = "tool_call"
	request.Trajectory.Generation = second.Generation
	request.Trajectory.Sequence = 2
	if result := ledgerDecision(t, restarted, request); result.Coverage != "unavailable" {
		t.Fatal("sequence gap accepted")
	}
}

func TestManagedTrajectoryCompactsCompletedHooksBeyondOldSessionLimit(t *testing.T) {
	s := ledgerSynchronizer(t)
	request := call(50)
	request.OperationVersionID = ledgerReadVersionID
	admission := admitTrajectoryFixture(t, s, request.Attribution.PrincipalID, request.Attribution.SessionID)
	for sequence := uint64(1); sequence <= maxTrajectoryResults+1; sequence++ {
		request.RequestID = fmt.Sprintf("00000000-0000-4000-8000-%012d", sequence)
		reads := []string{}
		if sequence > 1 {
			reads = []string{ledgerReadVersionID}
		}
		request.Phase = "tool_call"
		request.Result = nil
		request.Trajectory = &TrajectorySnapshot{SessionID: request.Attribution.SessionID, Generation: admission.Generation, Sequence: sequence, Complete: true, PriorReadOperationVersionIDs: reads}
		if result := ledgerDecision(t, s, request); result.Coverage != "evaluated" {
			t.Fatalf("call %d unavailable", sequence)
		}
		request.Phase = "tool_result"
		request.Result = json.RawMessage(`{"status":"found"}`)
		if result := ledgerDecision(t, s, request); result.Coverage != "evaluated" {
			t.Fatalf("result %d unavailable", sequence)
		}
	}
	session := s.trajectoryState.Sessions[0]
	if len(session.PendingHooks) != 0 || len(session.Calls) != 0 || len(session.Results) != 0 || session.Checkpoint.Sequence != maxTrajectoryResults+1 {
		t.Fatal("completed hook history kept growing")
	}
	request.Phase = "tool_call"
	request.Trajectory.Sequence = 1
	if result := ledgerDecision(t, s, request); result.Coverage != "unavailable" {
		t.Fatal("compacted hook became a fresh call")
	}
}

func TestManagedTrajectoryCapacityAndExplicitLegacyMigrationPreserveQueuedEvidence(t *testing.T) {
	s := ledgerSynchronizer(t)
	legacy := ledgerStart(t, s)
	// Ordinary managed admission leaves old applications' legacy protocol available.
	admitTrajectoryFixture(t, s, "managed", "managed")
	other := legacy
	other.Attribution.SessionID = "legacy-other"
	other.Trajectory = &TrajectorySnapshot{SessionID: "legacy-other", Start: true, Complete: true, PriorReadOperationVersionIDs: []string{}}
	if result := ledgerDecision(t, s, other); result.Coverage == "unavailable" {
		t.Fatal("managed admission disabled legacy application")
	}
	evidence := queuedObserve{ActionKey: "retained-evidence", Phase: "tool_call", Body: json.RawMessage(`{"formatVersion":1,"inputSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","attribution":{"principalId":"staff_123","sessionId":"task_123","resourceId":null},"report":{"operationVersionId":"00000000-0000-4000-8000-000000000008","phase":"tool_call","evaluation":{"requestId":"old"}}}`)}
	if _, err := s.enqueueObserve(evidence); err != nil {
		t.Fatal(err)
	}
	receipt := observedExecutionReceipt{OperationVersionID: ledgerReadVersionID, ActionKey: "effect-evidence", AttemptID: legacy.RequestID, Event: "unknown", InputSHA256: strings.Repeat("a", 64), ProviderIdempotencyKey: "original-effect", KeySHA256: strings.Repeat("b", 64), Proof: IdentityProof{IssuedAt: 1, ExpiresAt: 31, Signature: base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))}}
	if err := s.enqueueExecutionOutcome(queuedExecutionOutcome{Receipt: receipt}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(s.observeQueuePath())
	if err != nil {
		t.Fatal(err)
	}
	response := trajectoryLifecycleRequest(s, "/trajectory/sessions/migrate-legacy", map[string]bool{"disableLegacy": true})
	if response.Code != 200 {
		t.Fatal("explicit migration failed")
	}
	after, _ := os.ReadFile(s.observeQueuePath())
	if !bytes.Equal(before, after) {
		t.Fatal("migration modified pending evidence")
	}
	if len(s.trajectoryState.Sessions) != 1 || !s.trajectoryState.LegacyDisabled {
		t.Fatal("legacy histories not retired atomically")
	}
	restarted := &Synchronizer{options: s.options, state: s.state}
	if result := ledgerDecision(t, restarted, legacy); result.Coverage != "unavailable" {
		t.Fatal("retired legacy session reopened")
	}
	legacy.Trajectory.Complete = false
	if result := ledgerDecision(t, restarted, legacy); result.Coverage != "unavailable" {
		t.Fatal("incomplete legacy snapshot bypassed explicit protocol migration")
	}
	// Fill the remaining active slots in one valid journal transaction, then free
	// exactly one generation and admit another through the authenticated boundary.
	next := s.trajectoryState
	next.Sessions = append([]trajectorySession{}, next.Sessions...)
	for len(next.Sessions) < maxTrajectorySessions {
		next.HighWatermark++
		next.Sessions = append(next.Sessions, trajectorySession{PrincipalID: "capacity", SessionID: fmt.Sprintf("session-%d", next.HighWatermark), Generation: next.HighWatermark, Reads: []string{}, Calls: []trajectoryReadResult{}, Results: []trajectoryReadResult{}})
	}
	if err := s.saveTrajectoryLedgerLocked(next); err != nil {
		t.Fatal(err)
	}
	if response := trajectoryLifecycleRequest(s, "/trajectory/sessions", map[string]string{"principalId": "capacity", "sessionId": "new"}); response.Code != 409 {
		t.Fatal("active session bound ignored")
	}
	retired := next.Sessions[0]
	if response := trajectoryLifecycleRequest(s, "/trajectory/sessions/retire", map[string]any{"principalId": retired.PrincipalID, "sessionId": retired.SessionID, "generation": retired.Generation}); response.Code != 204 {
		t.Fatal("capacity retirement failed")
	}
	admitTrajectoryFixture(t, s, "capacity", "new")
}

func TestManagedTrajectoryAdmissionIsConcurrentAndDurableBeforeResponse(t *testing.T) {
	s := ledgerSynchronizer(t)
	var workers sync.WaitGroup
	generations := make(chan uint64, 8)
	for i := 0; i < 8; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			response := trajectoryLifecycleRequest(s, "/trajectory/sessions", map[string]string{"principalId": "principal", "sessionId": "shared"})
			var admission trajectoryAdmission
			if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &admission) != nil {
				t.Error("concurrent admission failed")
				return
			}
			generations <- admission.Generation
		}()
	}
	workers.Wait()
	close(generations)
	for generation := range generations {
		if generation != 1 {
			t.Fatal("concurrent admission allocated duplicate generations")
		}
	}
	// Unsafe storage must fail without advancing the in-memory issuance checkpoint.
	broken := ledgerSynchronizer(t)
	if err := broken.loadTrajectoryLedgerLocked(); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(target, []byte("preserved"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, broken.trajectoryLedgerPath()); err != nil {
		t.Fatal(err)
	}
	response := trajectoryLifecycleRequest(broken, "/trajectory/sessions", map[string]string{"principalId": "principal", "sessionId": "unsafe"})
	if response.Code != 503 || broken.trajectoryState.HighWatermark != 0 || len(broken.trajectoryState.Sessions) != 0 {
		t.Fatal("failed durable admission became usable")
	}
	preserved, _ := os.ReadFile(target)
	if string(preserved) != "preserved" {
		t.Fatal("unsafe storage overwritten")
	}
}

func TestManagedTrajectoryCounterTamperingCannotReuseExecutorSignature(t *testing.T) {
	s := ledgerSynchronizer(t)
	request := call(50)
	admission := admitTrajectoryFixture(t, s, request.Attribution.PrincipalID, request.Attribution.SessionID)
	request.Trajectory = &TrajectorySnapshot{SessionID: request.Attribution.SessionID, Generation: admission.Generation, Sequence: 1, Complete: true, PriorReadOperationVersionIDs: []string{}}
	for _, field := range []string{"generation", "sequence"} {
		changed := signedCall(t, s, request, "invoice-123")
		snapshot := *changed.Trajectory
		changed.Trajectory = &snapshot
		if field == "generation" {
			snapshot.Generation++
		} else {
			snapshot.Sequence++
		}
		body, _ := json.Marshal(changed)
		httpRequest := httptest.NewRequest(http.MethodPost, "/evaluate", bytes.NewReader(body))
		httpRequest.Header.Set("Authorization", "Bearer lifecycle-adapter")
		httpRequest.Header.Set("Idempotency-Key", "invoice-123")
		response := httptest.NewRecorder()
		EvaluationHandler(s, "lifecycle-adapter").ServeHTTP(response, httpRequest)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("%s tampering reused a valid executor proof: %d", field, response.Code)
		}
	}
	if s.trajectoryState.Sessions[0].IssuedSequence != 0 {
		t.Fatal("tampered proof mutated durable sequence")
	}
}

func TestManagedTrajectoryLifecycleRequiresAdapterAndRejectsCallerGeneration(t *testing.T) {
	s := ledgerSynchronizer(t)
	request := httptest.NewRequest(http.MethodPost, "/trajectory/sessions", bytes.NewBufferString(`{"principalId":"principal","sessionId":"session"}`))
	request.Header.Set("Authorization", "Bearer wrong")
	response := httptest.NewRecorder()
	TrajectorySessionHandler(s, "lifecycle-adapter", false).ServeHTTP(response, request)
	if response.Code != 401 {
		t.Fatal("unauthenticated admission accepted")
	}
	response = trajectoryLifecycleRequest(s, "/trajectory/sessions", map[string]any{"principalId": "principal", "sessionId": "session", "generation": 7})
	if response.Code != 400 {
		t.Fatal("caller-selected generation accepted")
	}
	response = trajectoryLifecycleRequest(s, "/trajectory/sessions/migrate-legacy", map[string]bool{"disableLegacy": false})
	if response.Code != 400 {
		t.Fatal("implicit legacy migration accepted")
	}
	if len(s.trajectoryState.Sessions) != 0 {
		t.Fatal("rejected lifecycle request mutated session history")
	}
}
