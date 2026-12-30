package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A denied advisory decision must not suppress executor evidence, and retry must never run a tool.
func checkObservedOutcomeQueueSurvivesRestartAndAuthenticatesEvidence(t *testing.T) {
	seed := sha256.Sum256([]byte("synthetic-observed-execution-fixture"))
	private := ed25519.NewKeyFromSeed(seed[:])
	public := private.Public().(ed25519.PublicKey)
	ready := false
	sends := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sends++
		if r.URL.Path != "/runtime/deployment/execution-receipts/observed" || r.Header.Get("Authorization") != "Bearer deployment-token" {
			t.Error("incorrect forwarding")
		}
		if !ready {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"receiptId":"00000000-0000-4000-8000-000000000010","actionId":"00000000-0000-4000-8000-000000000011","state":"succeeded","replayed":false}`))
	}))
	defer upstream.Close()
	options := Options{OrganisationID: "00000000-0000-4000-8000-000000000001", DeploymentID: "00000000-0000-4000-8000-000000000002", StateFile: filepath.Join(t.TempDir(), "private", "state"), Token: "deployment-token", ControlPlaneURL: upstream.URL, Client: upstream.Client(), ExecutorPublicKeys: []ed25519.PublicKey{public}, Now: time.Now}
	syncer := &Synchronizer{options: options}
	keyHash := sha256.Sum256(public)
	issuedAt := time.Now().Unix() - 60 // Delayed evidence is historical, not a fresh permission.
	receipt := observedExecutionReceipt{OperationVersionID: "00000000-0000-4000-8000-000000000003", ActionKey: "intent_123", AttemptID: "00000000-0000-4000-8000-000000000004", Event: "succeeded", InputSHA256: strings.Repeat("a", 64), ProviderIdempotencyKey: "effect_key", KeySHA256: hex.EncodeToString(keyHash[:]), Proof: IdentityProof{IssuedAt: issuedAt, ExpiresAt: issuedAt + 30}}
	receipt.Proof.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, syncer.observedReceiptStatement(receipt)))
	token := strings.Repeat("t", 32)
	invoke := func(value observedExecutionReceipt, authorization string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(value)
		r := httptest.NewRequest(http.MethodPost, "/execution/observed-receipts", bytes.NewReader(body))
		r.Header.Set("Authorization", authorization)
		r.Header.Set("Idempotency-Key", outcomeKey(value))
		w := httptest.NewRecorder()
		ObservedExecutionReceiptHandler(syncer, token).ServeHTTP(w, r)
		return w
	}
	if invoke(receipt, "Bearer wrong").Code != http.StatusUnauthorized {
		t.Fatal("wrong adapter authenticated")
	}
	changed := receipt
	changed.Event = "failed"
	if invoke(changed, "Bearer "+token).Code != http.StatusUnauthorized {
		t.Fatal("changed outcome signature accepted")
	}
	if response := invoke(receipt, "Bearer "+token); response.Code != http.StatusAccepted {
		t.Fatalf("unavailable call was not durably queued: %d", response.Code)
	}
	if invoke(receipt, "Bearer "+token).Code != http.StatusAccepted || len(syncer.observeQueue.Outcomes) != 1 {
		t.Fatal("retry duplicated queued evidence")
	}
	restarted := &Synchronizer{options: options}
	ready = true
	restarted.options.Now = func() time.Time { return time.UnixMilli(syncer.observeQueue.Outcomes[0].NextRetryAt) }
	if err := restarted.RetryObservations(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(restarted.observeQueue.Outcomes) != 0 || sends != 2 {
		t.Fatalf("delivery not drained: %d %d", len(restarted.observeQueue.Outcomes), sends)
	}
}

func checkObservedOutcomeRetryRotationSurvivesRestartWithoutDroppingFailedEvidence(t *testing.T) {
	syncer := decisionSynchronizer(t, nil)
	for i := 0; i <= maxObserveRetryBatch; i++ {
		receipt := observedExecutionReceipt{OperationVersionID: "00000000-0000-4000-8000-000000000003", ActionKey: fmt.Sprintf("intent-%d", i), AttemptID: fmt.Sprintf("00000000-0000-4000-8000-%012d", i), Event: "succeeded", InputSHA256: strings.Repeat("a", 64), ProviderIdempotencyKey: "effect-key", KeySHA256: strings.Repeat("b", 64), Proof: IdentityProof{IssuedAt: 1, ExpiresAt: 31, Signature: base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))}}
		if err := syncer.enqueueExecutionOutcome(queuedExecutionOutcome{Receipt: receipt}); err != nil {
			t.Fatal(err)
		}
	}
	delivered := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var receipt observedExecutionReceipt
		if json.NewDecoder(r.Body).Decode(&receipt) != nil {
			t.Error("invalid receipt body")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if receipt.ActionKey != fmt.Sprintf("intent-%d", maxObserveRetryBatch) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		delivered++
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"receiptId":"00000000-0000-4000-8000-000000000010","actionId":"00000000-0000-4000-8000-000000000011","state":"succeeded","replayed":false}`))
	}))
	defer upstream.Close()
	syncer.options.ControlPlaneURL, syncer.options.Client = upstream.URL, upstream.Client()
	if err := syncer.RetryObservations(context.Background()); err == nil {
		t.Fatal("failed reports were described as drained")
	}
	if delivered != 0 {
		t.Fatal("initial batch exceeded its limit")
	}
	restarted := &Synchronizer{options: syncer.options, state: syncer.state}
	if err := restarted.RetryObservations(context.Background()); err != nil {
		t.Fatal(err)
	}
	if delivered != 1 || len(restarted.observeQueue.Outcomes) != maxObserveRetryBatch {
		t.Fatal("valid outcome tail starved or failed evidence was discarded")
	}
	// Give every retained report four more opportunities after its first retry.
	now := restarted.retryNow()
	restarted.options.Now = func() time.Time { return now }
	for i := 1; i < maxReportRetries; i++ {
		now = now.Add(time.Hour)
		if err := restarted.RetryObservations(context.Background()); err == nil {
			t.Fatal("expected the upstream to reject due receipts")
		}
	}
	afterRestart := &Synchronizer{options: restarted.options}
	exhausted, err := afterRestart.exhaustedReports()
	if err != nil || len(exhausted) != maxObserveRetryBatch {
		t.Fatalf("exhausted report IDs were not retained: %d, %v", len(exhausted), err)
	}
	now = now.Add(time.Hour)
	if err := afterRestart.RetryObservations(context.Background()); err != nil {
		t.Fatal("exhausted reports were retried automatically", err)
	}
	const operator = "private-operator-token-used-by-test"
	handler := OperatorGapHandler(afterRestart, operator)
	body, err := json.Marshal(map[string]string{"id": exhausted[0]})
	if err != nil {
		t.Fatal(err)
	}
	for _, auth := range []string{"wrong", operator} {
		request := httptest.NewRequest(http.MethodPost, "/reports/resume", bytes.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+auth)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if auth != operator && response.Code != http.StatusUnauthorized ||
			auth == operator && response.Code != http.StatusNoContent {
			t.Fatalf("unexpected operator resume response: %d", response.Code)
		}
	}
	if err := afterRestart.RetryObservations(context.Background()); err == nil {
		t.Fatal("resumed receipt did not get a fresh delivery attempt")
	}
	remaining, err := afterRestart.exhaustedReports()
	if err != nil || len(remaining) != len(exhausted)-1 {
		t.Fatal("resuming one receipt changed another receipt's retry budget")
	}

}

func TestObservedExecutionRecovery(t *testing.T) {
	t.Run("ObservedOutcomeQueueSurvivesRestartAndAuthenticatesEvidence", checkObservedOutcomeQueueSurvivesRestartAndAuthenticatesEvidence)
	t.Run("ObservedOutcomeRetryRotationSurvivesRestartWithoutDroppingFailedEvidence", checkObservedOutcomeRetryRotationSurvivesRestartWithoutDroppingFailedEvidence)
}
