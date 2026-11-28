package qurl

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func ExampleConsumerAccessPolicy_requirePasskey() {
	policy := ConsumerAccessPolicy{
		Mode: "email_domain", Version: 1, EmailDomain: "example.com",
		RequirePasskey: true,
	}
	fmt.Println(policy.Validate())
	// Output: <nil>
}

func TestConsumerPasskeyRequirementIsPartOfPolicy(t *testing.T) {
	for _, mode := range []string{"email_capture", "email_domain", "invite_only", "review", "keys", "contract"} {
		p := ConsumerAccessPolicy{Mode: mode, Version: 1, RequirePasskey: true}
		if mode == "email_domain" {
			p.EmailDomain = "example.com"
		}
		if mode == "contract" {
			p.ContractID = "agreement"
		}
		err := p.Validate()
		if mode == "keys" || mode == "contract" {
			if err == nil {
				t.Fatalf("%s accepted require_passkey", mode)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		optional := p
		optional.RequirePasskey = false
		if p.SameDefinition(optional) || p.Equal(optional) {
			t.Fatal("passkey requirement was ignored")
		}
		data, err := json.Marshal(p)
		if err != nil || !strings.Contains(string(data), `"require_passkey":true`) {
			t.Fatalf("requirement not serialized: %s %v", data, err)
		}
	}
	for _, value := range []bool{false, true} {
		r := AccessRule{ID: "rule", Name: "Team", Mode: "review", RequirePasskey: &value}
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var decoded AccessRule
		if err = json.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.HasUnknownFields() || decoded.RequirePasskey == nil || *decoded.RequirePasskey != value {
			t.Fatalf("passkey setting lost: %#v", decoded)
		}
	}
}
