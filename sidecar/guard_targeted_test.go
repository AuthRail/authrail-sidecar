package sidecar

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func checkTargetedRedactionV2Conformance(t *testing.T) {
	raw, err := os.ReadFile("testdata/targeted-redaction-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Text, Expected string
		Mask           int
	}
	if err = json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, item := range cases {
		if actual := redactTargetedV2(item.Text, item.Mask); actual != item.Expected {
			t.Fatalf("mask %d: got %q want %q", item.Mask, actual, item.Expected)
		}
	}
}

func checkOneGuardVersionOnlyEvaluatesTheRequestedAction(t *testing.T) {
	first := decisionRail("00000000-0000-4000-8000-000000000010", "00000000-0000-4000-8000-000000000011", "guard", []map[string]any{{"id": "first", "phase": "tool_call", "when": decisionCondition("lte", 100), "outcome": "allow"}})
	second := decisionRail("00000000-0000-4000-8000-000000000010", "00000000-0000-4000-8000-000000000011", "guard", []map[string]any{{"id": "second", "phase": "tool_call", "when": decisionCondition("lte", 100), "outcome": "deny"}})
	secondOperation := "00000000-0000-4000-8000-000000000099"
	second["operationVersionId"] = secondOperation
	policy := decisionRail("00000000-0000-4000-8000-000000000020", "00000000-0000-4000-8000-000000000021", "policy", []map[string]any{{"id": "permit", "when": decisionCondition("lte", 100), "outcome": "allow"}})
	syncer := decisionSynchronizer(t, []map[string]any{first, second, policy})
	request := call(20)
	result, err := syncer.Evaluate(request)
	if err != nil || result.Outcome != "allow" {
		t.Fatalf("wrong action affected first binding: %+v %v", result, err)
	}
	request.OperationVersionID = secondOperation
	result, err = syncer.Evaluate(request)
	if err != nil || result.Outcome != "deny" {
		t.Fatalf("second action binding was lost: %+v %v", result, err)
	}
}

func checkTargetedRedactionV3Conformance(t *testing.T) {
	raw, err := os.ReadFile("testdata/expanded-redaction-v3.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Text, Expected string
		Mask           int
	}
	if err = json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	cases = append(cases, struct {
		Text, Expected string
		Mask           int
	}{Text: "Before sk_test_" + strings.Repeat("c", 24) + " after", Expected: "Before [REDACTED] after", Mask: 1})

	for _, item := range cases {
		if actual := redactTargetedV3(item.Text, item.Mask); actual != item.Expected {
			t.Fatalf("mask %d: got %q want %q", item.Mask, actual, item.Expected)
		}
	}
}

func TestTargetedRedactionCompatibility(t *testing.T) {
	t.Run("TargetedRedactionV2Conformance", checkTargetedRedactionV2Conformance)
	t.Run("TargetedRedactionV3Conformance", checkTargetedRedactionV3Conformance)
}
