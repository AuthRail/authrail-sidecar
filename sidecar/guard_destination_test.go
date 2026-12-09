package sidecar

import (
	"encoding/json"
	"os"
	"testing"
)

func TestWebDestinationV1Conformance(t *testing.T) {
	raw, err := os.ReadFile("testdata/destination-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Value, Policy string
		Match         bool
	}
	if err = json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, item := range cases {
		t.Run(item.Value+" -> "+item.Policy, func(t *testing.T) {
			if actual := matchesDestinationV1(item.Value, item.Policy); actual != item.Match {
				t.Fatalf("got %v want %v", actual, item.Match)
			}
		})
	}
	for _, policy := range []string{"example.com", "https://example.com/", "https://*.com", "https://example.com?x=1", "https://example.com/../admin", "https://127.0.0.1", "https://example.com:8443"} {
		if _, valid := parseDestinationPolicy(policy); valid {
			t.Errorf("accepted invalid policy %q", policy)
		}
	}
}

func TestWebDestinationComparisonKeepsUnavailableInputsUnresolved(t *testing.T) {
	node := map[string]any{"kind": "compare", "left": map[string]any{"root": "arguments", "path": []string{"url"}}, "comparison": "matches_destination_v1", "right": map[string]any{"kind": "literal", "value": "https://example.com"}}
	encoded, _ := json.Marshal(node)
	for _, args := range []map[string]any{{}, {"url": 42}, {"url": nil}} {
		matched, missing, err := evaluateCondition(encoded, args, nil, Attribution{}, nil, nil, 0)
		if err != nil || matched || len(missing) != 1 {
			t.Fatalf("unavailable URL cleared check: %v %v %v", matched, missing, err)
		}
	}
	matched, missing, err := evaluateCondition(encoded, map[string]any{"url": "https://example.com/policies"}, nil, Attribution{}, nil, nil, 0)
	if err != nil || !matched || len(missing) != 0 {
		t.Fatalf("permitted URL failed: %v %v %v", matched, missing, err)
	}
	node["right"] = map[string]any{"kind": "literal", "value": "http://example.com"}
	encoded, _ = json.Marshal(node)
	if _, _, err := evaluateCondition(encoded, map[string]any{"url": "https://example.com"}, nil, Attribution{}, nil, nil, 0); err == nil {
		t.Fatal("invalid saved policy accepted")
	}
}
