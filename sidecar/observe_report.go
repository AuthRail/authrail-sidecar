package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

type retainedObserve struct {
	ActionID          string  `json:"actionId"`
	CertificateID     string  `json:"certificateId"`
	ApprovalRequestID *string `json:"approvalRequestId"`
	ApprovalRequired  bool    `json:"approvalRequired,omitempty"`
	Replayed          bool    `json:"replayed"`
}

var errExecutorKeyClosed = errors.New("application key no longer accepts reports")

// retainObserve sends digests and decision metadata, never tool arguments or results.
// Failure is visible in the local response and cannot change the customer's tool call.
func (s *Synchronizer) retainObserve(ctx context.Context, actionKey string,
	request EvaluationRequest, evaluation Evaluation, traceparent string) (retainedObserve, string) {
	var retained retainedObserve
	if s.options.Token == "" || s.options.ControlPlaneURL == "" ||
		evaluation.BundleID == nil || evaluation.Coverage != "evaluated" {
		return retained, "unavailable"
	}
	body, err := s.observeIntake(actionKey, request, evaluation)
	if err != nil {
		return retained, "unavailable"
	}
	entry := queuedObserve{ActionKey: actionKey, Phase: request.Phase, Body: body, Traceparent: traceparent}
	// Persist before upload so a process crash cannot turn an accepted check into a silent gap.
	var claimed bool
	entry, claimed, err = s.enqueueObserveDelivery(entry, true)
	if err != nil {
		return retained, "unavailable"
	}
	if entry.BlockedReason != "" {
		return retained, "unavailable"
	}
	if !claimed {
		return retained, "queued"
	}
	defer s.releaseObserve(entry)
	// Enforce must receive a retained Action before the executor can run. Allow
	// the control plane's signing path a bounded window; Observe stays advisory.
	deadline := 750 * time.Millisecond
	if evaluation.Mode == "enforce" {
		deadline = 8 * time.Second
	}
	fastCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), deadline)
	defer cancel()
	retained, err = s.sendObserve(fastCtx, entry)
	if err != nil {
		if errors.Is(err, errExecutorKeyClosed) {
			_ = s.blockObserve(entry)
			return retainedObserve{}, "unavailable"
		}
		return retainedObserve{}, "queued"
	}
	_ = s.acknowledgeObserve(entry)
	return retained, "retained"
}

// observeIntake builds metadata only; the caller owns durable retention.
func (s *Synchronizer) observeIntake(actionKey string, request EvaluationRequest, evaluation Evaluation) ([]byte, error) {
	input, err := observeInputBytes(request)
	if err != nil {
		return nil, errors.New("evaluation report is invalid")
	}
	digest := sha256.Sum256(input)
	effectInput, err := observeEffectInputBytes(request)
	if err != nil {
		return nil, errors.New("evaluation report is invalid")
	}
	effectDigest := sha256.Sum256(effectInput)
	body, err := json.Marshal(struct {
		FormatVersion        int                  `json:"formatVersion"`
		InputSHA256          string               `json:"inputSha256"`
		EffectInputSHA256    string               `json:"effectInputSha256"`
		Attribution          Attribution          `json:"attribution"`
		IdentityVerification IdentityVerification `json:"identityVerification"`
		ExecutorProof        IdentityProof        `json:"executorProof"`
		ReviewSummary        *ReviewSummary       `json:"reviewSummary,omitempty"`
		Report               struct {
			OperationVersionID string     `json:"operationVersionId"`
			Phase              string     `json:"phase"`
			Evaluation         Evaluation `json:"evaluation"`
		} `json:"report"`
	}{FormatVersion: 1, InputSHA256: hex.EncodeToString(digest[:]),
		EffectInputSHA256: hex.EncodeToString(effectDigest[:]),
		Attribution:       request.Attribution, IdentityVerification: s.identityVerification(request, actionKey),
		ExecutorProof: request.IdentityProof, ReviewSummary: request.ReviewSummary, Report: struct {
			OperationVersionID string     `json:"operationVersionId"`
			Phase              string     `json:"phase"`
			Evaluation         Evaluation `json:"evaluation"`
		}{request.OperationVersionID, request.Phase, evaluation}})
	if err != nil {
		return nil, errors.New("evaluation report is invalid")
	}
	return body, nil
}

func (s *Synchronizer) sendObserve(ctx context.Context, entry queuedObserve) (retainedObserve, error) {
	var retained retainedObserve
	base := strings.TrimRight(s.options.ControlPlaneURL, "/")
	reportCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	httpRequest, err := http.NewRequestWithContext(reportCtx, http.MethodPost,
		base+"/runtime/deployment/observations", bytes.NewReader(entry.Body))
	if err != nil {
		return retained, err
	}
	httpRequest.Header.Set("Authorization", "Bearer "+s.options.Token)
	httpRequest.Header.Set("Idempotency-Key", entry.ActionKey)
	httpRequest.Header.Set("Content-Type", "application/json")
	if entry.Traceparent != "" {
		httpRequest.Header.Set("traceparent", entry.Traceparent)
	}
	response, err := s.options.Client.Do(httpRequest)
	if err != nil {
		return retained, errors.New("control plane is unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusCreated {
		if response.StatusCode == http.StatusConflict {
			var problem struct {
				Code string `json:"code"`
			}
			if decodeControlPlaneResponse(response.Body, 4096, &problem) == nil &&
				problem.Code == "EXECUTOR_KEY_CLOSED" {
				return retained, errExecutorKeyClosed
			}
		}
		return retained, errors.New("control plane did not retain the Observe report")
	}
	if err := decodeControlPlaneResponse(response.Body, 4096, &retained); err != nil ||
		!uuidPattern.MatchString(retained.ActionID) ||
		!uuidPattern.MatchString(retained.CertificateID) ||
		(retained.ApprovalRequired && retained.ApprovalRequestID == nil) ||
		(retained.ApprovalRequestID != nil &&
			!uuidPattern.MatchString(*retained.ApprovalRequestID)) {
		return retainedObserve{}, errors.New("control plane receipt is invalid")
	}
	return retained, nil
}

func observeInputBytes(request EvaluationRequest) ([]byte, error) {
	arguments, err := object(request.Arguments)
	if err != nil {
		return nil, err
	}
	if request.Phase == "tool_call" {
		return json.Marshal(struct {
			Arguments       map[string]any      `json:"arguments"`
			FactResolutions []FactResolution    `json:"factResolutions,omitempty"`
			Trajectory      *TrajectorySnapshot `json:"trajectory,omitempty"`
			GuardEvidence   []GuardEvidence     `json:"guardEvidence,omitempty"`
		}{arguments, request.FactResolutions, request.Trajectory, request.GuardEvidence})
	}
	if request.Phase == "tool_result" {
		result, err := object(request.Result)
		if err != nil {
			return nil, err
		}
		return json.Marshal(struct {
			Arguments       map[string]any      `json:"arguments"`
			Result          map[string]any      `json:"result"`
			FactResolutions []FactResolution    `json:"factResolutions,omitempty"`
			Trajectory      *TrajectorySnapshot `json:"trajectory,omitempty"`
			GuardEvidence   []GuardEvidence     `json:"guardEvidence,omitempty"`
		}{arguments, result, request.FactResolutions, request.Trajectory, request.GuardEvidence})
	}
	return nil, errors.New("Observe phase is invalid")
}

// The stable effect identity excludes refreshed facts, trajectory, and result data.
func observeEffectInputBytes(request EvaluationRequest) ([]byte, error) {
	arguments, err := object(request.Arguments)
	if err != nil {
		return nil, err
	}
	callEvidence := []GuardEvidence{}
	for _, proof := range request.GuardEvidence {
		if proof.Phase == "tool_call" {
			callEvidence = append(callEvidence, proof)
		}
	}
	return json.Marshal(struct {
		Arguments     map[string]any  `json:"arguments"`
		GuardEvidence []GuardEvidence `json:"guardEvidence,omitempty"`
	}{arguments, callEvidence})
}
