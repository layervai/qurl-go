package qurl

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	for _, value := range []*bool{nil, new(false), new(true)} {
		r := AccessRule{ID: "rule", Name: "Team", Mode: "review", RequirePasskey: value}
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var decoded AccessRule
		if err = json.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.HasUnknownFields() {
			t.Fatal("modeled requirement became unknown")
		}
		if value == nil {
			if decoded.RequirePasskey != nil || strings.Contains(string(data), "require_passkey") {
				t.Fatal("absent requirement did not stay absent")
			}
		} else if decoded.RequirePasskey == nil || *decoded.RequirePasskey != *value {
			t.Fatalf("passkey setting lost: %#v", decoded)
		}
	}
}

func TestConsumerPasskeyRequirementCannotDisappearOnHTTPReadback(t *testing.T) {
	for _, operation := range []string{"url", "connector", "update"} {
		for _, mode := range []string{"email_capture", "email_domain", "invite_only", "review"} {
			for _, echo := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/echo=%t", operation, mode, echo), func(t *testing.T) {
					version := int64(1)
					if operation == "update" {
						version = 2
					}
					policy := ConsumerAccessPolicy{Mode: mode, Version: version, RequirePasskey: true}
					if mode == "email_domain" {
						policy.EmailDomain = "example.com"
					}
					calls := 0
					api := doerFunc(func(req *http.Request) (*http.Response, error) {
						calls++
						var sent struct {
							Policy ConsumerAccessPolicy `json:"consumer_access"`
						}
						if err := json.NewDecoder(req.Body).Decode(&sent); err != nil {
							t.Fatal(err)
						}
						if !sent.Policy.RequirePasskey {
							t.Fatal("request lost passkey requirement")
						}
						actual := policy
						actual.RequirePasskey = echo
						data := map[string]any{"resource_id": testConnectorID, "crid": testConnectorCRID, "private": true, "status": "active", "target_url": privacyTestTargetURL, "consumer_access": actual}
						status := http.StatusCreated
						if operation == "connector" {
							data["type"], data["slug"], data["connector_routing_id"], data["knock_resource_id"] = "tunnel", testConnectorSlug, testConnectorRoutingID, testKnockID
						}
						if operation == "update" {
							status = http.StatusOK
						}
						body, err := json.Marshal(map[string]any{"data": data, "meta": map[string]any{"found_existing": false}})
						if err != nil {
							t.Fatal(err)
						}
						return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(body)))}, nil
					})
					client, err := NewClient(BearerToken("lv_test_policy"), WithBaseURL("https://api.example.test"), WithHTTPClient(api))
					if err != nil {
						t.Fatal(err)
					}
					switch operation {
					case "url":
						_, err = client.ProtectURL(t.Context(), privacyTestTargetURL, WithConsumerAccess(policy))
					case "connector":
						_, err = client.EnsureConnectorResourceWithOptions(t.Context(), testConnectorSlug, WithConsumerAccess(policy))
					case "update":
						err = client.UpdateConsumerAccess(t.Context(), testConnectorCRID, 1, policy)
					}
					if calls != 1 || (echo && err != nil) || (!echo && !errors.Is(err, ErrInvalidAPIResponse)) {
						t.Fatalf("readback echo=%t: calls=%d error=%v", echo, calls, err)
					}
				})
			}
		}
	}
}
