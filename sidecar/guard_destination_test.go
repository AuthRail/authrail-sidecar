package sidecar

import (
	"encoding/json"
	"os"
	"testing"
)

func checkWebDestinationV1Conformance(t *testing.T) {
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
		if actual := matchesDestinationV1(item.Value, item.Policy); actual != item.Match {
			t.Errorf("%q against %q: got %v want %v", item.Value, item.Policy, actual, item.Match)
		}
	}
	for _, policy := range []string{"example.com", "https://example.com/", "https://*.com", "https://example.com?x=1", "https://example.com/../admin", "https://127.0.0.1", "https://example.com:8443"} {
		if _, valid := parseDestinationPolicy(policy); valid {
			t.Errorf("accepted invalid policy %q", policy)
		}
	}
}

func TestDestinationGuard(t *testing.T) {
	t.Run("WebDestinationV1Conformance", checkWebDestinationV1Conformance)
}
