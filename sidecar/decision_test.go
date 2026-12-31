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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const decisionOperationID = "00000000-0000-4000-8000-000000000008"
const decisionRequestID = "00000000-0000-4000-8000-000000000009"

func checkGuardProcessingCannotBeClearedByMissingStaleOrChangedEvidence(t *testing.T) {
	requirement := GuardObligation{Kind: "sanitize", HandlerID: "redact", HandlerVersion: strings.Repeat("a", 64),
		Target: GuardTarget{Root: "arguments", Path: []string{"message"}}}
	guard := decisionRail("00000000-0000-4000-8000-000000000010", "00000000-0000-4000-8000-000000000011", "guard", []map[string]any{{
		"id": "safe", "phase": "tool_call", "when": decisionCondition("lte", 100), "outcome": "allow", "obligations": []GuardObligation{requirement}}})
	guard["content"].(map[string]any)["formatVersion"] = 3
	guard["operationContract"].(map[string]any)["availableFields"] = []map[string]any{{"root": "arguments", "path": []string{"message"}, "type": "string"}}
	policy := decisionRail("00000000-0000-4000-8000-000000000012", "00000000-0000-4000-8000-000000000013", "policy", []map[string]any{{"id": "ordinary", "when": decisionCondition("lte", 100), "outcome": "allow"}})
	syncer := decisionSynchronizerMode(t, []map[string]any{guard, policy}, "enforce")
	request := call(50)
	request.Arguments = json.RawMessage(`{"amount":50,"message":"safe"}`)
	digest := sha256.Sum256([]byte(`"safe"`))
	proof := GuardEvidence{BundleID: bundleID, HandlerID: requirement.HandlerID, HandlerVersion: requirement.HandlerVersion,
		Kind: requirement.Kind, Target: requirement.Target, Phase: "tool_call", InputSHA256: strings.Repeat("b", 64), OutputSHA256: hex.EncodeToString(digest[:])}
	for _, test := range []struct {
		name     string
		evidence []GuardEvidence
	}{
		{"missing", nil},
		{"duplicate", []GuardEvidence{proof, proof}},
		{"changed output", []GuardEvidence{func() GuardEvidence { value := proof; value.OutputSHA256 = strings.Repeat("c", 64); return value }()}},
		{"stale bundle", []GuardEvidence{func() GuardEvidence { value := proof; value.BundleID = decisionRequestID; return value }()}},
		{"wrong handler", []GuardEvidence{func() GuardEvidence { value := proof; value.HandlerVersion = strings.Repeat("d", 64); return value }()}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request.GuardEvidence = test.evidence
			decision, err := syncer.Evaluate(request)
			if err != nil || decision.Outcome == "allow" {
				t.Fatalf("processing bypass: %+v %v", decision, err)
			}
		})
	}
	request.GuardEvidence = []GuardEvidence{proof}
	allowed, err := syncer.Evaluate(request)
	if err != nil || allowed.Outcome != "allow" {
		t.Fatalf("exact processing evidence did not clear the Guard: %+v %v", allowed, err)
	}
	signed := signedCall(t, syncer, request, "processing-attempt")
	if err := syncer.verifyIdentityProof(signed, "processing-attempt"); err != nil {
		t.Fatal(err)
	}
	signed.GuardEvidence[0].InputSHA256 = strings.Repeat("e", 64)
	if syncer.verifyIdentityProof(signed, "processing-attempt") == nil {
		t.Fatal("changed provenance kept a valid signature")
	}
	request.GuardEvidence = []GuardEvidence{proof}
	callIdentity, _ := observeEffectInputBytes(request)
	request.Phase = "tool_result"
	request.Result = json.RawMessage(`{"text":"safe"}`)
	resultProof := proof
	resultProof.Phase = "tool_result"
	resultProof.Target = GuardTarget{Root: "result", Path: []string{"text"}}
	request.GuardEvidence = append(request.GuardEvidence, resultProof)
	resultIdentity, _ := observeEffectInputBytes(request)
	if !bytes.Equal(callIdentity, resultIdentity) {
		t.Fatal("result processing changed the business-effect identity")
	}
	request.GuardEvidence[0].InputSHA256 = strings.Repeat("f", 64)
	changedIdentity, _ := observeEffectInputBytes(request)
	if bytes.Equal(callIdentity, changedIdentity) {
		t.Fatal("different call processing reused the business-effect identity")
	}
}

func checkGuardRequirementReadDoesNotAuthorizeOrMutateState(t *testing.T) {
	policy := decisionRail("00000000-0000-4000-8000-000000000012", "00000000-0000-4000-8000-000000000013", "policy", []map[string]any{{"id": "ordinary", "when": decisionCondition("lte", 100), "outcome": "allow"}})
	syncer := decisionSynchronizerMode(t, []map[string]any{policy}, "enforce")
	before, _ := json.Marshal(syncer.state)
	request := httptest.NewRequest(http.MethodGet, "/guard-requirements?operationVersionId="+decisionOperationID+"&phase=tool_call", nil)
	request.Header.Set("Authorization", "Bearer adapter-token")
	response := httptest.NewRecorder()
	GuardRequirementsHandler(syncer, "adapter-token").ServeHTTP(response, request)
	var plan GuardPlan
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &plan) != nil || plan.Coverage != "evaluated" || len(plan.Requirements) != 0 || plan.BundleID == nil {
		t.Fatalf("invalid plan: %s", response.Body.String())
	}
	after, _ := json.Marshal(syncer.state)
	if !bytes.Equal(before, after) {
		t.Fatal("read changed persistent sidecar state")
	}
	if _, err := os.Stat(syncer.options.StateFile); !os.IsNotExist(err) {
		t.Fatal("planning wrote a state file")
	}
	request.Header.Set("Authorization", "Bearer wrong")
	response = httptest.NewRecorder()
	GuardRequirementsHandler(syncer, "adapter-token").ServeHTTP(response, request)
	if response.Code != 401 {
		t.Fatal("planning accepted an invalid adapter token")
	}
}

func decisionCondition(comparison string, value any) map[string]any {
	return map[string]any{"kind": "compare",
		"left":       map[string]any{"root": "arguments", "path": []string{"amount"}},
		"comparison": comparison,
		"right":      map[string]any{"kind": "literal", "value": value}}
}

func decisionRail(id, version, kind string, rules []map[string]any) map[string]any {
	return map[string]any{
		"railId": id, "versionId": version, "operationVersionId": decisionOperationID,
		"kind": kind, "operationContract": map[string]any{"requiredCoverage": []string{"tool_call"}},
		"content": map[string]any{"formatVersion": 2, "rules": rules},
	}
}

func decisionSynchronizer(t *testing.T, rails []map[string]any) *Synchronizer {
	return decisionSynchronizerMode(t, rails, "observe")
}

func decisionSynchronizerMode(t *testing.T, rails []map[string]any, mode string) *Synchronizer {
	t.Helper()
	return decisionSynchronizerForFormat(t, rails, mode, 1)
}

func decisionSynchronizerForFormat(t *testing.T, rails []map[string]any, mode string, formatVersion int) *Synchronizer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(der)
	now := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	manifest := map[string]any{
		"formatVersion": formatVersion, "bundleId": bundleID,
		"organisationId": organisationID, "deploymentId": deploymentID,
		"inventoryItemId": itemID, "inventoryRevisionId": revisionID,
		"sequence": 1, "mode": mode,
		"issuedAt":   now.Add(-time.Minute).Format("2006-01-02T15:04:05.000Z"),
		"activeFrom": now.Add(-time.Minute).Format("2006-01-02T15:04:05.000Z"),
		"expiresAt":  now.Add(time.Hour).Format("2006-01-02T15:04:05.000Z"),
		"rails":      rails,
	}
	payload, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(payload)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	config := Configuration{}
	config.Deployment.OrganisationID = organisationID
	config.Deployment.DeploymentID = deploymentID
	config.Deployment.InventoryItemID = itemID
	config.Deployment.InventoryRevision = revisionID
	config.Deployment.Mode = mode
	config.Deployment.Sequence = 1
	config.Deployment.ActiveBundleID = pointer(bundleID)
	config.Bundle = &SignedBundle{Payload: base64.RawURLEncoding.EncodeToString(payload),
		KeyID: "test-key", Algorithm: "ECDSA_SHA_256",
		Signature: base64.StdEncoding.EncodeToString(signature)}
	config.Bundle.VerificationKey.Format = "spki-der"
	config.Bundle.VerificationKey.Base64 = base64.StdEncoding.EncodeToString(der)
	config.Bundle.VerificationKey.SHA256 = hex.EncodeToString(fingerprint[:])
	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	return &Synchronizer{options: Options{OrganisationID: organisationID,
		DeploymentID: deploymentID, TrustedPins: map[string]struct{}{config.Bundle.VerificationKey.SHA256: {}},
		ExecutorPublicKey:  ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey),
		ExecutorPublicKeys: []ed25519.PublicKey{ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)},
		StateFile:          filepath.Join(stateDir, "state.json"), Now: func() time.Time { return now }},
		state: diskState{FormatVersion: 1, OrganisationID: organisationID,
			DeploymentID: deploymentID, Floor: 1, Current: &config}}
}

func signedCall(t *testing.T, syncer *Synchronizer, request EvaluationRequest, actionKey string) EvaluationRequest {
	return signedCallWithKey(t, syncer, request, actionKey,
		ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
}

func signedCallWithKey(t *testing.T, syncer *Synchronizer, request EvaluationRequest,
	actionKey string, privateKey ed25519.PrivateKey) EvaluationRequest {
	t.Helper()
	input, err := observeInputBytes(request)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(input)
	now := syncer.options.Now().Unix()
	request.IdentityProof = IdentityProof{IssuedAt: now, ExpiresAt: now + 30}
	reviewDigest, err := reviewSummaryDigest(request.ReviewSummary)
	if err != nil {
		t.Fatal(err)
	}
	statement := identityStatement{Type: "authrail.observe.executor.v1",
		OrganisationID: syncer.options.OrganisationID, DeploymentID: syncer.options.DeploymentID,
		RequestID: request.RequestID, ActionKey: actionKey,
		OperationVersionID: request.OperationVersionID, Phase: request.Phase,
		InputSHA256: hex.EncodeToString(digest[:]), Attribution: request.Attribution,
		ReviewSummarySHA256: reviewDigest,
		IssuedAt:            now, ExpiresAt: now + 30}
	message, err := json.Marshal(statement)
	if err != nil {
		t.Fatal(err)
	}
	request.IdentityProof.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, message))
	return request
}

func call(amount int) EvaluationRequest {
	args, _ := json.Marshal(map[string]any{"amount": amount})
	return EvaluationRequest{FormatVersion: 1, RequestID: decisionRequestID,
		OperationVersionID: decisionOperationID, Phase: "tool_call", Arguments: args,
		Attribution: Attribution{PrincipalID: "staff_123", SessionID: "task_123",
			PrincipalSource: "application_session", ResourceSource: "not_applicable"}}
}

func checkUnifiedBundleEvaluatesChecksForTheSameRailAndAction(t *testing.T) {
	sourceID := "00000000-0000-4000-8000-000000000030"
	checkID := "00000000-0000-4000-8000-000000000040"
	data := dataPlanRail(sourceID)
	data["checkId"] = checkID
	policy := decisionRail(data["railId"].(string), data["versionId"].(string), "policy", []map[string]any{{
		"id": "paidInvoice", "when": map[string]any{"kind": "compare",
			"left":       map[string]any{"root": "facts", "path": []string{"invoiceStatus"}},
			"comparison": "eq", "right": map[string]any{"kind": "literal", "value": "paid"}},
		"outcome": "allow", "reason": "Invoice is paid",
	}})
	policy["checkId"] = "00000000-0000-4000-8000-000000000041"
	policy["content"].(map[string]any)["factBindings"] = []map[string]any{{
		"factKey": "invoiceStatus", "dataCheckId": checkID,
	}}
	guard := decisionRail(data["railId"].(string), data["versionId"].(string), "guard", []map[string]any{{
		"id": "amountLimit", "phase": "tool_call", "when": decisionCondition("gt", 100),
		"outcome": "deny", "reason": "Amount exceeds the limit",
	}})
	guard["checkId"] = "00000000-0000-4000-8000-000000000042"
	syncer := decisionSynchronizerForFormat(t, []map[string]any{data, policy, guard}, "observe", 2)
	plan := syncer.dataPlan(decisionOperationID, "tool_call")
	if len(plan.Requirements) != 1 || plan.Requirements[0].SourceVersionID != sourceID {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	request := call(50)
	request.Arguments = json.RawMessage(`{"amount":50,"invoiceId":"in_1234"}`)
	request.FactResolutions = []FactResolution{{SourceVersionID: sourceID,
		ProviderAccountID: "acct_12345678", Lookup: "invoice.retrieve", LookupKey: "in_1234",
		AuthenticatedExecutor: true, Status: "ok", ObservedAt: syncer.options.Now().Format(time.RFC3339Nano),
		Value: map[string]any{"status": "paid"}}}
	allowed, err := syncer.Evaluate(request)
	if err != nil || allowed.Outcome != "allow" || len(allowed.RailVersionIDs) != 1 ||
		!contains(allowed.MatchedRuleIDs, policy["checkId"].(string)+":paidInvoice") {
		t.Fatalf("expected allow and one retained Rail identity: %+v %v", allowed, err)
	}
	request.Arguments = json.RawMessage(`{"amount":150,"invoiceId":"in_1234"}`)
	denied, err := syncer.Evaluate(request)
	if err != nil || denied.Outcome != "deny" ||
		!contains(denied.MatchedRuleIDs, guard["checkId"].(string)+":amountLimit") {
		t.Fatalf("expected Guard deny: %+v %v", denied, err)
	}
}

func checkObserveUsesOnlyExactFreshSignedDataFacts(t *testing.T) {
	sourceVersionID := "00000000-0000-4000-8000-000000000030"
	dataVersionID := "00000000-0000-4000-8000-000000000031"
	data := decisionRail("00000000-0000-4000-8000-000000000032", dataVersionID, "data", nil)
	data["sourceContextVersionId"] = sourceVersionID
	data["sourceContextContract"] = map[string]any{
		"formatVersion": 1, "provider": "stripe", "lookup": "invoice.retrieve",
		"providerAccountId": "acct_12345678", "queryField": map[string]any{
			"root": "arguments", "path": []string{"invoiceId"}},
		"factKey": "invoiceStatus", "resultField": "status",
		"maxAgeSeconds": 60, "timeoutMs": 1000, "failure": "unavailable"}
	policy := decisionRail("00000000-0000-4000-8000-000000000033",
		"00000000-0000-4000-8000-000000000034", "policy", []map[string]any{{
			"id": "paidInvoice", "when": map[string]any{"kind": "compare",
				"left":       map[string]any{"root": "facts", "path": []string{"invoiceStatus"}},
				"comparison": "eq", "right": map[string]any{"kind": "literal", "value": "paid"}},
			"outcome": "allow", "reason": "Invoice is paid"}})
	policy["content"].(map[string]any)["factBindings"] = []map[string]any{{
		"factKey": "invoiceStatus", "dataRailVersionId": dataVersionID}}
	syncer := decisionSynchronizer(t, []map[string]any{data, policy})
	request := call(50)
	request.Arguments = json.RawMessage(`{"amount":50,"invoiceId":"in_1234"}`)
	request.FactResolutions = []FactResolution{{SourceVersionID: sourceVersionID,
		ProviderAccountID: "acct_12345678", Lookup: "invoice.retrieve", LookupKey: "in_1234",
		AuthenticatedExecutor: true, Status: "ok", ObservedAt: syncer.options.Now().Add(-10 * time.Second).Format(time.RFC3339Nano),
		Value: map[string]any{"status": "paid"}}}
	allowed, err := syncer.Evaluate(request)
	if err != nil || allowed.Outcome != "allow" || len(allowed.Facts) != 1 ||
		allowed.Facts[0].Status != "trusted" || allowed.Facts[0].LookupKeySHA256 == "" ||
		allowed.Facts[0].AgeSeconds != 10 {
		t.Fatalf("fresh exact fact was not used: %+v %v", allowed, err)
	}
	for name, change := range map[string]func(*EvaluationRequest){
		"wrong account": func(value *EvaluationRequest) { value.FactResolutions[0].ProviderAccountID = "acct_87654321" },
		"stale": func(value *EvaluationRequest) {
			value.FactResolutions[0].ObservedAt = syncer.options.Now().Add(-time.Hour).Format(time.RFC3339Nano)
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := request
			changed.FactResolutions = append([]FactResolution(nil), request.FactResolutions...)
			change(&changed)
			response, err := syncer.Evaluate(changed)
			if err != nil || response.Outcome != "additional_context_required" ||
				len(response.Facts) != 1 || response.Facts[0].Status == "trusted" ||
				len(response.Unresolved) != 1 {
				t.Fatalf("uncertain fact allowed: %+v %v", response, err)
			}
		})
	}
	signed := signedCall(t, syncer, request, "invoice-123")
	if err := syncer.verifyIdentityProof(signed, "invoice-123"); err != nil {
		t.Fatal(err)
	}
	signed.FactResolutions[0].ProviderAccountID = "acct_87654321"
	if syncer.verifyIdentityProof(signed, "invoice-123") == nil {
		t.Fatal("changed fact passed application signature")
	}
}

func checkExecutorProofRejectsSpoofedIdentityAndReplay(t *testing.T) {
	syncer := decisionSynchronizer(t, nil)
	request := call(50)
	request.ReviewSummary = &ReviewSummary{Title: "Pay invoice", Fields: []ReviewSummaryField{
		{Label: "Amount", Value: "400"},
	}}
	signed := signedCall(t, syncer, request, "invoice-123")
	if err := syncer.verifyIdentityProof(signed, "invoice-123"); err != nil {
		t.Fatal(err)
	}
	changed := signed
	changed.ReviewSummary = &ReviewSummary{Title: "Pay invoice", Fields: []ReviewSummaryField{
		{Label: "Amount", Value: "4000"},
	}}
	if syncer.verifyIdentityProof(changed, "invoice-123") == nil {
		t.Fatal("changed review context passed executor proof")
	}
	changed = signed
	changed.Attribution.PrincipalID = "other_staff"
	if syncer.verifyIdentityProof(changed, "invoice-123") == nil {
		t.Fatal("changed principal passed executor proof")
	}
	changed = signed
	changed.Attribution.PrincipalSource = "service_identity"
	if syncer.verifyIdentityProof(changed, "invoice-123") == nil {
		t.Fatal("changed caller source passed executor proof")
	}
	changed = signed
	changed.Arguments = json.RawMessage(`{"amount":500}`)
	if syncer.verifyIdentityProof(changed, "invoice-123") == nil {
		t.Fatal("changed input passed executor proof")
	}
	changed = signed
	changed.Phase = "tool_result"
	changed.Result = json.RawMessage(`{"status":"done"}`)
	if syncer.verifyIdentityProof(changed, "invoice-123") == nil {
		t.Fatal("changed phase passed executor proof")
	}
	if syncer.verifyIdentityProof(signed, "different-action") == nil {
		t.Fatal("changed action key passed executor proof")
	}
	syncer.options.DeploymentID = "00000000-0000-4000-8000-000000000099"
	if syncer.verifyIdentityProof(signed, "invoice-123") == nil {
		t.Fatal("different deployment accepted proof")
	}
	syncer.options.DeploymentID = deploymentID
	syncer.options.Now = func() time.Time { return time.Unix(signed.IdentityProof.ExpiresAt, 0) }
	if syncer.verifyIdentityProof(signed, "invoice-123") == nil {
		t.Fatal("expired proof was accepted")
	}
}

func checkContextualExtractionCannotReturnAnUnreviewedDecision(t *testing.T) {
	sourceVersionID := "00000000-0000-4000-8000-000000000130"
	dataVersionID := "00000000-0000-4000-8000-000000000131"
	data := decisionRail("00000000-0000-4000-8000-000000000132", dataVersionID, "data", nil)
	data["sourceContextVersionId"] = sourceVersionID
	data["sourceContextContract"] = map[string]any{
		"formatVersion": 5, "kind": "extraction", "sourceIdentity": "support.messages",
		"accountBoundary": "tenant_123", "lookup": "message.read",
		"queryField": map[string]any{"root": "arguments", "path": []string{"messageId"}},
		"factKey":    "sensitive", "resultPath": []string{"sensitive"}, "valueType": "boolean",
		"modelId": "model.v1", "modelConfigSha256": strings.Repeat("a", 64),
		"promptVersion": "prompt.v1", "maxInputBytes": 4096, "maxOutputBytes": 256,
		"maxAgeSeconds": 60, "timeoutMs": 2000, "failure": "unavailable"}
	policy := decisionRail("00000000-0000-4000-8000-000000000133",
		"00000000-0000-4000-8000-000000000134", "policy", []map[string]any{{
			"id": "ordinary", "when": map[string]any{"kind": "compare",
				"left":       map[string]any{"root": "facts", "path": []string{"sensitive"}},
				"comparison": "eq", "right": map[string]any{"kind": "literal", "value": false}},
			"outcome": "allow"}})
	policy["content"].(map[string]any)["factBindings"] = []map[string]any{{
		"factKey": "sensitive", "dataRailVersionId": dataVersionID}}
	syncer := decisionSynchronizer(t, []map[string]any{data, policy})
	request := call(50)
	request.Arguments = json.RawMessage(`{"amount":50,"messageId":"msg_123"}`)
	request.FactResolutions = []FactResolution{{SourceVersionID: sourceVersionID,
		SourceIdentity: "support.messages", AccountBoundary: "tenant_123",
		Lookup: "message.read", LookupKey: "msg_123", AuthenticatedExecutor: true,
		Status: "ok", ObservedAt: syncer.options.Now().Add(-20 * time.Second).Format(time.RFC3339Nano),
		Value: map[string]any{"sensitive": false}, Extraction: &ExtractionProvenance{
			SourceSHA256: strings.Repeat("b", 64), SourceBytes: 120,
			SourceLocation: "message:msg_123", ModelID: "model.v1",
			ModelConfigSHA256: strings.Repeat("a", 64), PromptVersion: "prompt.v1",
			ExtractedAt: syncer.options.Now().Add(-10 * time.Second).Format(time.RFC3339Nano)}}}
	allowed, err := syncer.Evaluate(request)
	if err != nil || allowed.Outcome != "allow" || allowed.Facts[0].Status != "trusted" ||
		allowed.Facts[0].Extraction == nil ||
		allowed.Facts[0].Extraction.SourceLocation != "message:msg_123" {
		t.Fatalf("reviewed assertion not evaluated: %+v %v", allowed, err)
	}
	signed := signedCall(t, syncer, request, "invoice-123")
	if err := syncer.verifyIdentityProof(signed, "invoice-123"); err != nil {
		t.Fatal(err)
	}
	changed := signed
	changed.FactResolutions = append([]FactResolution(nil), signed.FactResolutions...)
	provenance := *signed.FactResolutions[0].Extraction
	changed.FactResolutions[0].Extraction = &provenance
	changed.FactResolutions[0].Extraction.SourceLocation = "message:changed"
	if syncer.verifyIdentityProof(changed, "invoice-123") == nil {
		t.Fatal("changed extraction location passed the signature")
	}
	request.FactResolutions[0].Status = "uncertain"
	uncertain, err := syncer.Evaluate(request)
	if err != nil || uncertain.Outcome != "additional_context_required" ||
		uncertain.Facts[0].Uncertainty != "uncertain" {
		t.Fatalf("uncertain assertion authorized: %+v %v", uncertain, err)
	}
	request.FactResolutions[0].Status = "ok"
	request.FactResolutions[0].Extraction.ModelID = "different"
	untrusted, err := syncer.Evaluate(request)
	if err != nil || untrusted.Outcome != "additional_context_required" {
		t.Fatalf("changed model authorized: %+v %v", untrusted, err)
	}
	request.FactResolutions[0].Extraction.ModelID = "model.v1"
	request.FactResolutions[0].ObservedAt = syncer.options.Now().Add(-2 * time.Minute).Format(time.RFC3339Nano)
	stale, err := syncer.Evaluate(request)
	if err != nil || stale.Outcome != "additional_context_required" || stale.Facts[0].Status != "stale" {
		t.Fatalf("stale reading authorized: %+v %v", stale, err)
	}
	request.FactResolutions[0].ObservedAt = syncer.options.Now().Add(-20 * time.Second).Format(time.RFC3339Nano)
	request.FactResolutions[0].Value["sensitive"] = "false"
	wrongType, err := syncer.Evaluate(request)
	if err != nil || wrongType.Outcome != "additional_context_required" ||
		wrongType.Facts[0].Status != "untrusted" {
		t.Fatalf("wrongly typed reading authorized: %+v %v", wrongType, err)
	}
}

func TestUnifiedRailEvaluation(t *testing.T) {
	t.Run("UnifiedBundleEvaluatesChecksForTheSameRailAndAction", checkUnifiedBundleEvaluatesChecksForTheSameRailAndAction)
	t.Run("OneGuardVersionOnlyEvaluatesTheRequestedAction", checkOneGuardVersionOnlyEvaluatesTheRequestedAction)
}

func TestReviewedDataEvidence(t *testing.T) {
	t.Run("ObserveUsesOnlyExactFreshSignedDataFacts", checkObserveUsesOnlyExactFreshSignedDataFacts)
	t.Run("ContextualExtractionCannotReturnAnUnreviewedDecision", checkContextualExtractionCannotReturnAnUnreviewedDecision)
}

func TestCallIdentity(t *testing.T) {
	t.Run("ExecutorProofRejectsSpoofedIdentityAndReplay", checkExecutorProofRejectsSpoofedIdentityAndReplay)
}

func TestGuardRequirementsAndEvidence(t *testing.T) {
	t.Run("GuardRequirementReadDoesNotAuthorizeOrMutateState", checkGuardRequirementReadDoesNotAuthorizeOrMutateState)
	t.Run("GuardProcessingCannotBeClearedByMissingStaleOrChangedEvidence", checkGuardProcessingCannotBeClearedByMissingStaleOrChangedEvidence)
	t.Run("GuardDeclarationsRejectUnknownSemantics", checkGuardDeclarationsRejectUnknownSemantics)
	t.Run("SensitiveBuiltinEvidenceRequiresExactOutput", checkSensitiveBuiltinEvidenceRequiresExactOutput)
}

func TestReviewedTrajectoryEvaluation(t *testing.T) {
	t.Run("TrajectoryLedgerAppliesReviewedPriorActivityAndRejectsUnprovenEffects", checkTrajectoryLedgerAppliesReviewedPriorActivityAndRejectsUnprovenEffects)
}
