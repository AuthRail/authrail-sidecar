package sidecar

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func fallbackRail() map[string]any {
	rail := decisionRail("00000000-0000-4000-8000-000000000012", "00000000-0000-4000-8000-000000000013", "policy", []map[string]any{{"id": "ordinary", "when": decisionCondition("lte", 100), "outcome": "allow"}})
	rail["operationContract"].(map[string]any)["approvalSupported"] = true
	rail["operationContract"].(map[string]any)["availableFields"] = []map[string]any{{"root": "arguments", "path": []string{"text"}, "type": "string"}, {"root": "arguments", "path": []string{"amount"}, "type": "number"}}
	rail["content"].(map[string]any)["contextual"] = map[string]any{"enabled": true, "instructions": "Allow legitimate expense descriptions; block prohibited expenses; request approval when uncertain.", "fields": []map[string]any{{"root": "arguments", "path": []string{"text"}}}}
	return rail
}

func fallbackSigner(t *testing.T, s *Synchronizer, rail map[string]any, request EvaluationRequest) func(func(*contextualValue)) ContextualFinding {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	bundle := s.state.Current.Bundle
	bundle.VerificationKey.Base64 = base64.StdEncoding.EncodeToString(der)
	fingerprint := sha256.Sum256(der)
	bundle.VerificationKey.SHA256 = hex.EncodeToString(fingerprint[:])
	s.options.TrustedPins = map[string]struct{}{bundle.VerificationKey.SHA256: {}}
	payload, _ := base64.RawURLEncoding.DecodeString(bundle.Payload)
	digest := sha256.Sum256(payload)
	sig, _ := ecdsa.SignASN1(rand.Reader, key, digest[:])
	bundle.Signature = base64.StdEncoding.EncodeToString(sig)
	input, _ := observeInputBytes(request)
	inputDigest := sha256.Sum256(input)
	attribution, _ := json.Marshal(request.Attribution)
	attributionDigest := sha256.Sum256(attribution)
	material, _ := json.Marshal([]string{"Reviewed <description> & context"})
	materialDigest := sha256.Sum256(material)
	base := contextualValue{Type: "authrail.contextual.finding.v2", OrganisationID: organisationID, DeploymentID: deploymentID, BundleID: bundleID, RailVersionID: rail["versionId"].(string), OperationVersionID: decisionOperationID, RequestID: request.RequestID, Phase: "tool_call", InputSHA256: hex.EncodeToString(inputDigest[:]), AttributionSHA256: hex.EncodeToString(attributionDigest[:]), MaterialSHA256: hex.EncodeToString(materialDigest[:]), Status: "trusted", Outcome: "allow", IssuedAt: s.options.Now(), ExpiresAt: s.options.Now().Add(30 * time.Second)}
	return func(change func(*contextualValue)) ContextualFinding {
		value := base
		change(&value)
		data, _ := json.Marshal(value)
		hash := sha256.Sum256(data)
		signature, _ := ecdsa.SignASN1(rand.Reader, key, hash[:])
		return ContextualFinding{Payload: base64.RawURLEncoding.EncodeToString(data), KeyID: bundle.KeyID, Algorithm: "ECDSA_SHA_256", Signature: base64.StdEncoding.EncodeToString(signature)}
	}
}

func TestFallbackFindingsBindExactCallAndDeterministicDecisionWins(t *testing.T) {
	rail := fallbackRail()
	s := decisionSynchronizerMode(t, []map[string]any{rail}, "enforce")
	request := call(101)
	request.Arguments = json.RawMessage(`{"amount":101,"text":"Reviewed <description> & context"}`)
	sign := fallbackSigner(t, s, rail, request)
	cases := []struct {
		name, outcome string
		change        func(*contextualValue)
	}{
		{"allow", "allow", func(*contextualValue) {}}, {"deny", "deny", func(v *contextualValue) { v.Outcome = "deny" }}, {"approval", "approval_required", func(v *contextualValue) { v.Outcome = "approval_required" }}, {"uncertain", "approval_required", func(v *contextualValue) { v.Outcome = "uncertain" }},
		{"refused", "additional_context_required", func(v *contextualValue) { v.Status = "refused" }}, {"expired", "additional_context_required", func(v *contextualValue) { v.ExpiresAt = s.options.Now() }}, {"different caller", "additional_context_required", func(v *contextualValue) { v.AttributionSHA256 = strings.Repeat("f", 64) }}, {"different input", "additional_context_required", func(v *contextualValue) { v.InputSHA256 = strings.Repeat("f", 64) }}, {"different material", "additional_context_required", func(v *contextualValue) { v.MaterialSHA256 = strings.Repeat("f", 64) }}, {"different bundle", "additional_context_required", func(v *contextualValue) { v.BundleID = deploymentID }}, {"v1 cannot supply decision", "additional_context_required", func(v *contextualValue) { v.Type = "authrail.contextual.finding.v1" }}, {"typed value forbidden", "additional_context_required", func(v *contextualValue) { v.Value = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request.ContextualFindings = []ContextualFinding{sign(tc.change)}
			value, err := s.Evaluate(request)
			if err != nil || value.Outcome != tc.outcome {
				t.Fatalf("%+v %v", value, err)
			}
		})
	}
	request.ContextualFindings = nil
	value, err := s.Evaluate(request)
	if err != nil || value.Outcome != "additional_context_required" || len(value.contextualRequirements) != 1 {
		t.Fatalf("missing finding did not remain closed: %+v %v", value, err)
	}
	request.ContextualFindings = []ContextualFinding{sign(func(*contextualValue) {}), sign(func(*contextualValue) {})}
	value, _ = s.Evaluate(request)
	if value.Outcome != "additional_context_required" {
		t.Fatalf("duplicate passed: %+v", value)
	}
	request = call(50)
	request.Arguments = json.RawMessage(`{"amount":50,"text":"Reviewed <description> & context"}`)
	request.ContextualFindings = []ContextualFinding{sign(func(v *contextualValue) { v.Outcome = "deny" })}
	value, _ = s.Evaluate(request)
	if value.Outcome != "allow" || len(value.Contextual) != 0 {
		t.Fatalf("AI overrode deterministic decision: %+v", value)
	}
}

func preflight(t *testing.T, s *Synchronizer, request EvaluationRequest) contextualPlan {
	t.Helper()
	request = signedCall(t, s, request, "review-payment")
	body, _ := json.Marshal(request)
	req := httptest.NewRequest(http.MethodPost, "/contextual-requirements", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer adapter-token")
	req.Header.Set("Idempotency-Key", "review-payment")
	res := httptest.NewRecorder()
	ContextualHandler(s, "adapter-token").ServeHTTP(res, req)
	if res.Code != 200 {
		t.Fatalf("preflight status %d: %s", res.Code, res.Body.String())
	}
	var plan contextualPlan
	if json.Unmarshal(res.Body.Bytes(), &plan) != nil {
		t.Fatal("bad plan")
	}
	return plan
}

func TestFallbackPreflightSelectsOnlyIndeterminateRailsAndNeverReinterpretsMissingData(t *testing.T) {
	for _, scenario := range []string{"indeterminate", "known allow", "missing field", "known deny", "known approval", "another rail allows", "approval unsupported", "unreviewed field"} {
		t.Run(scenario, func(t *testing.T) {
			rail := fallbackRail()
			rails := []map[string]any{rail}
			request := call(101)
			request.Arguments = json.RawMessage(`{"amount":101,"text":"Reviewed <description> & context"}`)
			expected := 1
			switch scenario {
			case "known allow":
				request.Arguments = json.RawMessage(`{"amount":50,"text":"Reviewed <description> & context"}`)
				expected = 0
			case "missing field":
				request.Arguments = json.RawMessage(`{"text":"Reviewed <description> & context"}`)
				expected = 0
			case "known deny", "known approval", "another rail allows":
				outcome := "allow"
				if scenario == "known deny" {
					outcome = "deny"
					expected = 0
				}
				if scenario == "known approval" {
					outcome = "approval_required"
					expected = 0
				}
				other := decisionRail("00000000-0000-4000-8000-000000000014", "00000000-0000-4000-8000-000000000015", "policy", []map[string]any{{"id": "always", "when": map[string]any{"kind": "always"}, "outcome": outcome}})
				rails = append(rails, other)
			case "approval unsupported":
				rail["operationContract"].(map[string]any)["approvalSupported"] = false
				expected = 0
			case "unreviewed field":
				rail["operationContract"].(map[string]any)["availableFields"] = []any{}
				expected = 0
			}
			s := decisionSynchronizerMode(t, rails, "enforce")
			plan := preflight(t, s, request)
			if plan.FormatVersion != 2 || len(plan.Requirements) != expected {
				t.Fatalf("wrong plan %+v", plan)
			}
			if expected == 1 {
				req := plan.Requirements[0]
				if req.Assessment != nil || req.Phase != "tool_call" || len(req.Fields) != 1 {
					t.Fatalf("private instructions/legacy assessment leaked: %+v", req)
				}
			}
		})
	}
}

func TestFallbackRelayV2ProofOrderAndMaterialProtection(t *testing.T) {
	rail := fallbackRail()
	s := decisionSynchronizerMode(t, []map[string]any{rail}, "enforce")
	request := signedContextualReading(s, rail["versionId"].(string), "tool_call", "Reviewed <description> & context")
	request.FormatVersion = 2
	request.AssessmentID = ""
	material, _ := base64.RawURLEncoding.DecodeString(request.Material)
	digest := sha256.Sum256(material)
	statement := fmt.Sprintf(`{"type":"authrail.contextual.request.v2","organisationId":%q,"deploymentId":%q,"bundleId":%q,"railVersionId":%q,"operationVersionId":%q,"requestId":%q,"phase":%q,"inputSha256":%q,"attributionSha256":%q,"materialSha256":%q,"keySha256":%q,"issuedAt":%d,"expiresAt":%d}`, organisationID, deploymentID, request.BundleID, request.RailVersionID, request.OperationVersionID, request.RequestID, request.Phase, request.InputSHA256, request.AttributionSHA256, hex.EncodeToString(digest[:]), request.KeySHA256, request.Proof.IssuedAt, request.Proof.ExpiresAt)
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	request.Proof.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, []byte(statement)))
	if !s.validContextualRequest(request) {
		t.Fatal("v2 exact proof failed")
	}
	changed := request
	changed.InputSHA256 = strings.Repeat("f", 64)
	if s.validContextualRequest(changed) {
		t.Fatal("changed input accepted")
	}
	changed = request
	changed.Material = base64.RawURLEncoding.EncodeToString([]byte(`["different text"]`))
	if s.validContextualRequest(changed) {
		t.Fatal("changed material accepted")
	}
	changed = request
	changed.AssessmentID = "retired"
	if s.validContextualRequest(changed) {
		t.Fatal("retired assessment accepted")
	}
	changed = request
	changed.Phase = "tool_result"
	if s.validContextualRequest(changed) {
		t.Fatal("unsupported result fallback accepted")
	}
}
