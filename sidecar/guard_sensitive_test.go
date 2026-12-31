package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// Fixed formats must not silently grow into broad personal-data guesses or partial-number matches.
func checkSensitiveFormatBoundaries(t *testing.T) {
	for _, test := range []struct {
		profile, text string
		matches       bool
	}{
		{"email_address_v1", "Contact user.name+tag@example.com.", true},
		{"email_address_v1", "user@example.co.uk", true},
		{"email_address_v1", "user@localhost", false},
		{"email_address_v1", "user..name@example.com", false},
		{"email_address_v1", "user.@example.com", false},
		{"email_address_v1", strings.Repeat("a", 65) + "@example.com", false},
		{"email_address_v1", "user@example.c", false},
		{"email_address_v1", "user@example.123", false},
		{"email_address_v1", "user@example.com-", false},
		{"payment_card_v1", "4111 1111 1111 1111", true},
		{"payment_card_v1", "3782-822463-10005", true},
		{"payment_card_v1", "4111111111111112", false},
		{"payment_card_v1", "0000000000000000", false},
		{"payment_card_v1", "411111111111111112345", false},
		{"payment_card_v1", "４１１１１１１１１１１１１１１１", false},
	} {
		if got := sensitiveFormatV1(test.profile, test.text); got != test.matches {
			t.Errorf("%s format mismatch for %q", test.profile, test.text)
		}
	}
}

// A signed digest cannot substitute another built-in version or claim unsanitized output is safe.
func checkSensitiveBuiltinEvidenceRequiresExactOutput(t *testing.T) {
	for _, test := range []struct{ id, version, unsafe, safe string }{
		{emailRedactionHandlerID, emailRedactionHandlerVersion, "user@example.com", "[REDACTED]"},
		{paymentCardRedactionHandlerID, paymentCardRedactionHandlerVersion, "4111 1111 1111 1111", "[REDACTED]"},
		{withholdFieldHandlerID, withholdFieldHandlerVersion, "otherwise public", "[WITHHELD]"},
	} {
		item := GuardObligation{Kind: "sanitize", HandlerID: test.id, HandlerVersion: test.version, Target: GuardTarget{Root: "arguments", Path: []string{"text"}}}
		changed := item
		changed.HandlerVersion = strings.Repeat("a", 64)
		if !validGuardObligation(item, "tool_call") || validGuardObligation(changed, "tool_call") {
			t.Fatal("builtin version check failed")
		}
		for _, text := range []string{test.unsafe, test.safe} {
			encoded, _ := json.Marshal(text)
			digest := sha256.Sum256(encoded)
			proof := GuardEvidence{BundleID: bundleID, HandlerID: test.id, HandlerVersion: test.version, Kind: "sanitize", Target: item.Target, Phase: "tool_call", InputSHA256: strings.Repeat("a", 64), OutputSHA256: hex.EncodeToString(digest[:])}
			statuses := evaluateGuardObligations([]GuardRequirement{{RailVersionID: "rail", RuleID: "rule", GuardObligation: item}}, []GuardEvidence{proof}, "tool_call", bundleID, map[string]any{"text": text}, nil)
			if (statuses[0].Status == "fulfilled") != (text == test.safe) {
				t.Fatalf("unsafe built-in output accepted: %+v", statuses)
			}
		}
	}
}

// Unknown profiles and oversized trees cannot bypass pre-disclosure traversal.
func checkDisclosureTraversalRejectsUnreviewedOrOversizedConditions(t *testing.T) {
	node := map[string]any{"kind": "compare", "left": GuardTarget{Root: "arguments", Path: []string{"text"}},
		"comparison": "matches_sensitive_v1", "right": map[string]any{"kind": "literal", "value": "unknown"}}
	raw, _ := json.Marshal(map[string]any{"kind": "not", "condition": node})
	count := 0
	if _, err := collectDisclosureProtections(raw, 0, &count); err == nil {
		t.Fatal("nested unknown profile accepted")
	}
	node["right"] = map[string]any{"kind": "literal", "value": "email_address_v1"}
	raw, _ = json.Marshal(node)
	for i := 0; i < 9; i++ {
		raw, _ = json.Marshal(map[string]any{"kind": "not", "condition": raw})
	}
	count = 0
	if _, err := collectDisclosureProtections(raw, 0, &count); err == nil {
		t.Fatal("overdeep disclosure tree accepted")
	}
	leaf, _ := json.Marshal(node)
	branch := map[string]any{"kind": "all", "conditions": []json.RawMessage{leaf, leaf, leaf, leaf, leaf, leaf, leaf, leaf}}
	branchRaw, _ := json.Marshal(branch)
	raw, _ = json.Marshal(map[string]any{"kind": "any", "conditions": []json.RawMessage{branchRaw, branchRaw, branchRaw, branchRaw, branchRaw, branchRaw, branchRaw, branchRaw}})
	count = 0
	if _, err := collectDisclosureProtections(raw, 0, &count); err == nil {
		t.Fatal("oversized disclosure tree accepted")
	}
}

func TestSensitiveFormatGuard(t *testing.T) {
	t.Run("SensitiveFormatBoundaries", checkSensitiveFormatBoundaries)
	t.Run("CredentialGuardDecisions", checkCredentialGuardDecisions)
}
