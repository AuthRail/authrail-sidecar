package sidecar

import (
	"encoding/json"
	"strings"
	"testing"
)

func credentialCondition(root string) map[string]any {
	return map[string]any{"kind": "compare", "left": map[string]any{"root": root, "path": []string{"text"}},
		"comparison": "matches_credentials_v1", "right": map[string]any{"kind": "literal", "value": "credential_formats_v1"}}
}

// A missing field or unsupported profile cannot turn a credential check into an
// ordinary allow; call and result checks must use the same deterministic detector.
func checkCredentialGuardDecisions(t *testing.T) {
	for _, phase := range []string{"tool_call", "tool_result"} {
		root := "arguments"
		if phase == "tool_result" {
			root = "result"
		}
		guard := decisionRail("00000000-0000-4000-8000-000000000010", "00000000-0000-4000-8000-000000000011", "guard", []map[string]any{{
			"id": "credentials", "phase": phase, "when": credentialCondition(root), "outcome": "deny"}})
		guard["operationContract"].(map[string]any)["requiredCoverage"] = []string{"tool_call", "tool_result"}
		policy := decisionRail("00000000-0000-4000-8000-000000000012", "00000000-0000-4000-8000-000000000013", "policy", []map[string]any{{"id": "ordinary", "when": decisionCondition("lte", 100), "outcome": "allow"}})
		policy["operationContract"].(map[string]any)["requiredCoverage"] = []string{"tool_call", "tool_result"}
		s := decisionSynchronizerMode(t, []map[string]any{guard, policy}, "enforce")
		for _, sample := range []struct {
			name, text, outcome string
		}{
			{"github", `"ghp_` + strings.Repeat("a", 36) + `"`, "deny"},
			{"missing", "", "additional_context_required"},
		} {
			// Exercise a missing call field and a classified result field.
			if (phase == "tool_result") != (sample.name == "github") {
				continue
			}
			t.Run(phase+"/"+sample.name, func(t *testing.T) {
				request := call(50)
				request.Phase = phase
				material := `{"amount":50`
				if sample.text != "" {
					material += `,"text":` + sample.text
				}
				material += "}"
				if phase == "tool_call" {
					request.Arguments = json.RawMessage(material)
				} else {
					request.Result = json.RawMessage(material)
				}
				decision, err := s.Evaluate(request)
				if err != nil || decision.Outcome != sample.outcome {
					t.Fatalf("credential guard returned %+v: %v", decision, err)
				}
			})
		}
	}
	for _, right := range []map[string]any{{"kind": "literal", "value": "another_profile"}, {"kind": "field", "field": map[string]any{"root": "arguments", "path": []string{"profile"}}}} {
		node := credentialCondition("arguments")
		node["right"] = right
		raw, _ := json.Marshal(node)
		if _, _, err := evaluateCondition(raw, map[string]any{"text": "safe", "profile": "credential_formats_v1"}, nil, Attribution{}, nil, nil, 0); err == nil {
			t.Fatal("invalid credential profile was accepted")
		}
	}
}
