package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

func contextualRequestType(version int) string {
	if version == 2 {
		return "authrail.contextual.request.v2"
	}
	return "authrail.contextual.request.v1"
}
func isFallback(config contextualConfiguration) bool {
	return config.Fields != nil || config.Instructions != ""
}

// New fallback contracts select exact reviewed material, never arbitrary object fields.
func validFallbackConfiguration(rail railBinding) bool {
	config := rail.Content.Contextual
	if rail.Kind != "policy" || len(config.Assessments) != 0 {
		return false
	}
	if !config.Enabled {
		return len(config.Fields) == 0 && config.Instructions == ""
	}
	if !rail.OperationContract.ApprovalSupported {
		return false
	}
	if strings.TrimSpace(config.Instructions) == "" || len(config.Instructions) > 4000 || len(config.Fields) < 1 || len(config.Fields) > 4 {
		return false
	}
	seen := map[string]bool{}
	for _, target := range config.Fields {
		if target.Root != "arguments" || len(target.Path) < 1 || len(target.Path) > 8 {
			return false
		}
		for _, part := range target.Path {
			if !trajectoryFieldPattern.MatchString(part) || part == "__proto__" || part == "prototype" || part == "constructor" {
				return false
			}
		}
		identity := target.Root + ":" + strings.Join(target.Path, ".")
		if seen[identity] {
			return false
		}
		seen[identity] = true
		reviewed := false
		for _, available := range rail.OperationContract.AvailableFields {
			if available.Root == target.Root && strings.Join(available.Path, ".") == strings.Join(target.Path, ".") && available.Type == "string" {
				reviewed = true
			}
		}
		if !reviewed {
			return false
		}
	}
	return true
}

// Preflight is a read-only evaluation: no decision recording or protected execution.
func (s *Synchronizer) serveContextualPreflight(w http.ResponseWriter, r *http.Request) {
	if len(r.Header.Values("Idempotency-Key")) != 1 || !actionKeyPattern.MatchString(r.Header.Get("Idempotency-Key")) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxEvaluationRequestBytes))
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	var request EvaluationRequest
	if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF || len(request.ContextualFindings) != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !identityRefPattern.MatchString(request.Attribution.PrincipalID) || !identityRefPattern.MatchString(request.Attribution.SessionID) || (request.Attribution.ResourceID != nil && !identityRefPattern.MatchString(*request.Attribution.ResourceID)) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if s.verifyIdentityProof(request, r.Header.Get("Idempotency-Key")) != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	s.trajectoryMu.Lock()
	if s.verifyTrajectoryLocked(&request, r.Header.Get("Idempotency-Key")) != nil {
		s.trajectoryMu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	evaluation, err := s.Evaluate(request)
	s.trajectoryMu.Unlock()
	if err != nil {
		writeEvaluationPreparationError(w, err)
		return
	}
	plan := s.contextualPlan(request.OperationVersionID, request.Phase)
	if (plan.BundleID == nil) != (evaluation.BundleID == nil) || (plan.BundleID != nil && *plan.BundleID != *evaluation.BundleID) || plan.Sequence != evaluation.Sequence {
		writeEvaluationPreparationError(w, errConfigurationChanged)
		return
	}
	selected := []contextualRequirement{}
	if evaluation.Coverage == "evaluated" && !evaluation.contextualBypassAI {
		// A known deterministic business decision always wins, including allow.
		if (evaluation.Outcome == "indeterminate" || evaluation.Outcome == "additional_context_required") && len(evaluation.Unresolved) == 0 {
			selected = append(selected, evaluation.contextualRequirements...)
		}
		// Immutable published v1 Rails retain their existing typed-finding reader.
		if evaluation.Outcome == "additional_context_required" {
			for _, requirement := range plan.Requirements {
				if requirement.Assessment != nil {
					selected = append(selected, requirement)
				}
			}
		}
	}
	plan.FormatVersion = 2
	plan.Requirements = selected
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(plan)
}

func (s *Synchronizer) resolveFallback(rail railBinding, request EvaluationRequest, args, result map[string]any, current *Configuration, manifest *Manifest) (string, ContextualSummary) {
	summary := ContextualSummary{RailVersionID: rail.VersionID, CheckID: rail.CheckID, Status: "unavailable"}
	// Missing or untrusted interpretation never authorizes an operation.
	outcome := "additional_context_required"
	input, err := observeInputBytes(request)
	if err != nil {
		return "additional_context_required", summary
	}
	inputDigest := sha256.Sum256(input)
	attribution, err := json.Marshal(request.Attribution)
	if err != nil {
		return "additional_context_required", summary
	}
	attributionDigest := sha256.Sum256(attribution)
	material := []string{}
	for _, target := range rail.Content.Contextual.Fields {
		value, missing := resolve(target, args, result)
		text, ok := value.(string)
		if len(missing) > 0 || !ok || strings.TrimSpace(text) == "" {
			summary.Status = "unavailable"
			return "additional_context_required", summary
		}
		material = append(material, text)
	}
	encoded, _ := json.Marshal(material)
	if len(encoded) > 16384 {
		return "additional_context_required", summary
	}
	materialDigest := sha256.Sum256(encoded)
	for _, signed := range request.ContextualFindings {
		value, decodeErr := s.decodeContextualFinding(signed, current)
		if decodeErr != nil {
			summary.Status = "untrusted"
			return "additional_context_required", summary
		}
		if value.RailVersionID != rail.VersionID || value.CheckID != rail.CheckID {
			continue
		}
		if value.Type != "authrail.contextual.finding.v2" || value.AssessmentID != "" || value.Value != nil || summary.Finding != nil ||
			value.OrganisationID != s.options.OrganisationID || value.DeploymentID != s.options.DeploymentID || value.BundleID != manifest.BundleID ||
			value.OperationVersionID != request.OperationVersionID || value.RequestID != request.RequestID || value.Phase != request.Phase ||
			value.InputSHA256 != hex.EncodeToString(inputDigest[:]) || value.AttributionSHA256 != hex.EncodeToString(attributionDigest[:]) || value.MaterialSHA256 != hex.EncodeToString(materialDigest[:]) ||
			value.IssuedAt.IsZero() || !value.ExpiresAt.After(value.IssuedAt) || value.ExpiresAt.Sub(value.IssuedAt) > time.Minute || value.ExpiresAt.After(manifest.ExpiresAt) || !value.ExpiresAt.After(s.options.Now()) || value.IssuedAt.After(s.options.Now().Add(5*time.Second)) {
			summary.Status = "untrusted"
			summary.Finding = nil
			summary.Outcome = ""
			return "additional_context_required", summary
		}
		copy := signed
		summary.Finding = &copy
		if value.Status != "trusted" {
			summary.Status = value.Status
			if value.Status != "unavailable" && value.Status != "refused" {
				summary.Status = "untrusted"
				summary.Finding = nil
			}
			outcome = "additional_context_required"
			continue
		}
		switch value.Outcome {
		case "allow", "deny", "approval_required":
			outcome = value.Outcome
			summary.Outcome = outcome
			summary.Status = "trusted"
		case "uncertain":
			outcome = "approval_required"
			summary.Outcome = outcome
			summary.Status = "uncertain"
		default:
			summary.Status = "untrusted"
			summary.Finding = nil
			summary.Outcome = ""
			return "additional_context_required", summary
		}
	}
	return outcome, summary
}
