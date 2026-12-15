package sidecar

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
)

const maxEvaluationRequestBytes = 512 * 1024

var actionKeyPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
var identityRefPattern = actionKeyPattern

// EvaluationHandler accepts only requests from the protected local adapter.
// The deployment credential is never accepted on this listener.
func EvaluationHandler(syncer *Synchronizer, adapterToken string, telemetry ...*Telemetry) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		supplied := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if len(r.Header.Values("Authorization")) != 1 ||
			!strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") ||
			subtle.ConstantTimeCompare([]byte(supplied), []byte(adapterToken)) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if len(r.Header.Values("Idempotency-Key")) != 1 ||
			!actionKeyPattern.MatchString(r.Header.Get("Idempotency-Key")) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		traceparent, valid := requestTraceparent(r)
		if !valid {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxEvaluationRequestBytes)
		defer r.Body.Close()
		decoder := json.NewDecoder(r.Body)
		decoder.UseNumber()
		decoder.DisallowUnknownFields()
		var request EvaluationRequest
		if err := decoder.Decode(&request); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var trailing any
		if decoder.Decode(&trailing) != io.EOF {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !identityRefPattern.MatchString(request.Attribution.PrincipalID) ||
			!identityRefPattern.MatchString(request.Attribution.SessionID) ||
			(request.Attribution.ResourceID != nil &&
				!identityRefPattern.MatchString(*request.Attribution.ResourceID)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if err := syncer.verifyIdentityProof(request, r.Header.Get("Idempotency-Key")); err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if err := syncer.checkExpectedBundle(request.ExpectedBundle); err != nil {
			writeEvaluationPreparationError(w, err)
			return
		}
		syncer.trajectoryMu.Lock()
		if err := syncer.verifyTrajectoryLocked(&request, r.Header.Get("Idempotency-Key")); err != nil {
			syncer.trajectoryMu.Unlock()
			writeTrajectoryUnavailable(w, request, syncer.Snapshot().Mode, telemetry...)
			return
		}
		evaluation, err := syncer.Evaluate(request)
		if err != nil {
			syncer.trajectoryMu.Unlock()
			writeEvaluationPreparationError(w, err)
			return
		}
		trajectoryErr := syncer.recordTrajectoryResultLocked(request, r.Header.Get("Idempotency-Key"), evaluation)
		pendingRenewal := errors.Is(trajectoryErr, errTrajectoryRenewal)
		if trajectoryErr != nil && !pendingRenewal {
			_ = syncer.markTrajectoryGapLocked(request)
			syncer.trajectoryMu.Unlock()
			writeTrajectoryUnavailable(w, request, syncer.Snapshot().Mode, telemetry...)
			return
		}
		syncer.trajectoryMu.Unlock()
		retained, status := syncer.retainObserve(r.Context(), r.Header.Get("Idempotency-Key"), request, evaluation, traceparent)
		if pendingRenewal {
			// Do not hold the local trajectory lock across the control-plane call.
			// Failed or ambiguous retention never supplies a new prior-read fact.
			syncer.trajectoryMu.Lock()
			if status != "retained" || !uuidPattern.MatchString(retained.ActionID) || !uuidPattern.MatchString(retained.CertificateID) {
				_ = syncer.markTrajectoryGapLocked(request)
				syncer.trajectoryMu.Unlock()
				writeTrajectoryUnavailable(w, request, syncer.Snapshot().Mode, telemetry...)
				return
			}
			if err := syncer.recordTrajectoryResultLocked(request, r.Header.Get("Idempotency-Key"), evaluation, retained.CertificateID); err != nil {
				_ = syncer.markTrajectoryGapLocked(request)
				syncer.trajectoryMu.Unlock()
				writeTrajectoryUnavailable(w, request, syncer.Snapshot().Mode, telemetry...)
				return
			}
			syncer.trajectoryMu.Unlock()
		}
		if status == "retained" {
			evaluation.RecordingStatus = status
			evaluation.ActionID = retained.ActionID
			evaluation.ApprovalRequestID = retained.ApprovalRequestID
			evaluation.CertificateID = retained.CertificateID
			evaluation.ReportReplayed = &retained.Replayed
			// The server may restrict an allowed operation using the application's
			// human-confirmation preference. The retained, signed Rail report above
			// stays unchanged; this gate can never relax a Rail decision.
			if retained.ApprovalRequired && evaluation.Outcome == "allow" {
				evaluation.Outcome = "approval_required"
				evaluation.ReasonCodes = append(evaluation.ReasonCodes, "application_confirmation_required")
			}
		} else {
			evaluation.RecordingStatus = status
		}
		if len(telemetry) > 0 && telemetry[0] != nil {
			telemetry[0].RecordDecision(r.Context(), evaluation, request.Phase)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(evaluation)
	})
}

func writeTrajectoryUnavailable(w http.ResponseWriter, request EvaluationRequest, mode string, telemetry ...*Telemetry) {
	w.Header().Set("Content-Type", "application/json")
	evaluation := Evaluation{RequestID: request.RequestID, Mode: mode,
		Enforced: false, Coverage: "unavailable", Outcome: "additional_context_required",
		ReasonCodes: []string{"trajectory_unverified"},
		Unresolved: []UnresolvedField{{Root: "trajectory",
			Path: []string{"priorReadOperationVersionIds"}, Reason: "unavailable"}},
		RecordingStatus: "unavailable"}
	if len(telemetry) > 0 && telemetry[0] != nil {
		telemetry[0].logs.emit(runtimeLogEvent{Event: "check_unavailable", RequestID: logID(request.RequestID),
			Phase: logChoice(request.Phase, "tool_call", "tool_result"), Mode: logChoice(mode, "observe", "enforce"),
			Outcome: "additional_context_required", Recording: "unavailable"})
	}
	_ = json.NewEncoder(w).Encode(evaluation)
}

func writeEvaluationPreparationError(w http.ResponseWriter, err error) {
	if errors.Is(err, errConfigurationChanged) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"code":"configuration_changed"}`))
		return
	}
	w.WriteHeader(http.StatusBadRequest)
}
