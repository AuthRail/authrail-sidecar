package sidecar

import (
	"encoding/json"
	"testing"
	"time"
)

func availabilityRail(mode string) map[string]any {
	data := decisionRail("00000000-0000-4000-8000-000000000230", "00000000-0000-4000-8000-000000000231", "data", nil)
	data["sourceContextVersionId"] = "00000000-0000-4000-8000-000000000232"
	data["sourceContextContract"] = map[string]any{"formatVersion": 4, "kind": "sdk", "sourceIdentity": "finance.service", "accountBoundary": "tenant_123", "lookup": "supplier.read", "queryField": map[string]any{"root": "arguments", "path": []string{"supplierId"}}, "factKey": "supplierLimit", "resultPath": []string{"limit"}, "valueType": "number", "maxAgeSeconds": 60, "timeoutMs": 1000, "failure": "unavailable"}
	data["operationContract"].(map[string]any)["approvalSupported"] = true
	if mode != "" {
		data["content"].(map[string]any)["unavailableOutcome"] = mode
	}
	return data
}
func availabilityPolicy(outcome string) map[string]any {
	return decisionRail("00000000-0000-4000-8000-000000000233", "00000000-0000-4000-8000-000000000234", "policy", []map[string]any{{"id": "business_rule", "when": map[string]any{"kind": "always"}, "outcome": outcome}})
}
func checkDataAvailabilityExceptionPreservesMissingEvidenceAndBusinessPriority(t *testing.T) {
	for _, test := range []struct{ name, mode, policy, want string }{
		{"explicit approval", "approval_required", "allow", "approval_required"}, {"business deny wins", "approval_required", "deny", "deny"},
	} {
		t.Run(test.name, func(t *testing.T) {
			syncer := decisionSynchronizer(t, []map[string]any{availabilityRail(test.mode), availabilityPolicy(test.policy)})
			request := call(50)
			request.Arguments = json.RawMessage(`{"supplierId":"supplier_123"}`)
			result, err := syncer.Evaluate(request)
			if err != nil || result.Outcome != test.want || len(result.Facts) != 1 || result.Facts[0].Status != "unavailable" {
				t.Fatalf("incorrect missing-data decision: %+v %v", result, err)
			}
			if test.mode != "" && test.policy != "deny" && len(result.Unresolved) != 1 {
				t.Fatalf("missing evidence disappeared: %+v", result)
			}
		})
	}
}
func checkDataAvailabilitySuccessDoesNotCreatePolicyAuthority(t *testing.T) {
	syncer := decisionSynchronizer(t, []map[string]any{availabilityRail("approval_required")})
	request := call(50)
	request.Arguments = json.RawMessage(`{"supplierId":"supplier_123"}`)
	request.FactResolutions = []FactResolution{{SourceVersionID: "00000000-0000-4000-8000-000000000232", SourceIdentity: "finance.service", AccountBoundary: "tenant_123", Lookup: "supplier.read", LookupKey: "supplier_123", AuthenticatedExecutor: true, Status: "ok", ObservedAt: syncer.options.Now().Add(-time.Second).Format(time.RFC3339Nano), Value: map[string]any{"limit": float64(100000)}}}
	result, err := syncer.Evaluate(request)
	if err != nil || result.Outcome != "indeterminate" || result.Facts[0].Status != "trusted" {
		t.Fatalf("data created business permission: %+v %v", result, err)
	}
}
func checkDataAvailabilityApprovalNeedsReviewedActionCapability(t *testing.T) {
	data := availabilityRail("approval_required")
	data["operationContract"].(map[string]any)["approvalSupported"] = false
	syncer := decisionSynchronizer(t, []map[string]any{data, availabilityPolicy("allow")})
	request := call(50)
	request.Arguments = json.RawMessage(`{"supplierId":"supplier_123"}`)
	result, err := syncer.Evaluate(request)
	if err != nil || result.Coverage != "unavailable" {
		t.Fatalf("unsupported approval was accepted: %+v %v", result, err)
	}
}

func checkDataAvailabilityCannotApproveUntrustedAccountEvidence(t *testing.T) {
	syncer := decisionSynchronizer(t, []map[string]any{availabilityRail("approval_required"), availabilityPolicy("allow")})
	request := call(50)
	request.Arguments = json.RawMessage(`{"supplierId":"supplier_123"}`)
	request.FactResolutions = []FactResolution{{SourceVersionID: "00000000-0000-4000-8000-000000000232", SourceIdentity: "finance.service", AccountBoundary: "different_tenant", Lookup: "supplier.read", LookupKey: "supplier_123", AuthenticatedExecutor: true, Status: "ok", ObservedAt: syncer.options.Now().Format(time.RFC3339Nano), Value: map[string]any{"limit": float64(100000)}}}
	result, err := syncer.Evaluate(request)
	if err != nil || result.Outcome != "additional_context_required" || result.Facts[0].Status != "untrusted" {
		t.Fatalf("untrusted account reached approval: %+v %v", result, err)
	}
}

func TestDataAvailabilityPolicy(t *testing.T) {
	t.Run("DataAvailabilityExceptionPreservesMissingEvidenceAndBusinessPriority", checkDataAvailabilityExceptionPreservesMissingEvidenceAndBusinessPriority)
	t.Run("DataAvailabilitySuccessDoesNotCreatePolicyAuthority", checkDataAvailabilitySuccessDoesNotCreatePolicyAuthority)
	t.Run("DataAvailabilityApprovalNeedsReviewedActionCapability", checkDataAvailabilityApprovalNeedsReviewedActionCapability)
	t.Run("DataAvailabilityCannotApproveUntrustedAccountEvidence", checkDataAvailabilityCannotApproveUntrustedAccountEvidence)
}
