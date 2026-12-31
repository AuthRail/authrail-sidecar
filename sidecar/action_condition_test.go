package sidecar

import (
	"encoding/json"
	"testing"
)

func actionRule(outcome string) map[string]any {
	return map[string]any{"id": "action", "when": map[string]any{"kind": "always"}, "outcome": outcome}
}
func checkActionLevelPolicyUsesExactBoundOperationWithoutArguments(t *testing.T) {
	policy := decisionRail("00000000-0000-4000-8000-000000000012", "00000000-0000-4000-8000-000000000013", "policy", []map[string]any{actionRule("allow")})
	syncer := decisionSynchronizerMode(t, []map[string]any{policy}, "enforce")
	request := call(0)
	request.Arguments = json.RawMessage(`{}`)
	allowed, err := syncer.Evaluate(request)
	if err != nil || allowed.Outcome != "allow" || len(allowed.Unresolved) != 0 || allowed.Enforced {
		t.Fatalf("action allowance failed: %+v %v", allowed, err)
	}
	request.OperationVersionID = "00000000-0000-4000-8000-000000000099"
	other, err := syncer.Evaluate(request)
	if err != nil || other.Outcome == "allow" {
		t.Fatalf("action condition escaped exact version: %+v %v", other, err)
	}
}
func checkActionConditionRejectsUnreviewedFieldsInEvaluationAndDisclosure(t *testing.T) {
	for _, raw := range []string{`{"kind":"always","conditions":[]}`, `{"kind":"always","value":false}`, `{"kind":"always","left":{"root":"arguments","path":["page"]}}`} {
		if _, _, err := evaluateCondition(json.RawMessage(raw), nil, nil, Attribution{}, nil, nil, 0); err == nil {
			t.Fatalf("accepted malformed action condition: %s", raw)
		}
		nodes := 0
		if _, err := collectDisclosureProtections(json.RawMessage(raw), 0, &nodes); err == nil {
			t.Fatalf("disclosure accepted malformed action condition: %s", raw)
		}
	}
	nodes := 0
	fields, err := collectDisclosureProtections(json.RawMessage(`{"kind":"always"}`), 0, &nodes)
	if err != nil || len(fields) != 0 {
		t.Fatalf("action condition invented disclosure fields: %+v %v", fields, err)
	}
}

func TestActionLevelPolicy(t *testing.T) {
	t.Run("ActionLevelPolicyUsesExactBoundOperationWithoutArguments", checkActionLevelPolicyUsesExactBoundOperationWithoutArguments)
	t.Run("ActionConditionRejectsUnreviewedFieldsInEvaluationAndDisclosure", checkActionConditionRejectsUnreviewedFieldsInEvaluationAndDisclosure)
}
