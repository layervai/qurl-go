package qurl

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/layervai/qurl-go/relayknock"
)

func TestConsumerProofIndependentVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/consumer_proof_v1_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Proof     ConsumerProof `json:"proof"`
		Challenge string        `json:"challenge_b64"`
	}
	if err = json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, vector := range vectors {
		challenge, err := vector.Proof.Challenge()
		if err != nil || base64.RawURLEncoding.EncodeToString(challenge[:]) != vector.Challenge {
			t.Fatalf("proof vector mismatch: %v", err)
		}
	}
}

func TestConsumerEnrollmentUnsupportedCellReceivesNoPrivateContinuation(t *testing.T) {
	fixture := newCRIDLinkFixture(t)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewConsumerEnrollmentClient(fixture.crid, key.Bytes(), fixture.cfg)
	if err != nil {
		t.Fatal(err)
	}
	fixture.peer.respond(cridLinkDenied(t, "52601"))
	_, err = client.Exchange(t.Context(), ConsumerEnrollmentOperation{Action: "verify", EnrollmentReference: strings.Repeat("secret", 4), VerificationCode: "12345678"})
	if !errors.Is(err, ErrCRIDLinkUnavailable) {
		t.Fatalf("unsupported: %v", err)
	}
	knocks := fixture.peer.seen()
	if len(knocks) != 1 || bytes.Contains(knocks[0].body, []byte("secret")) || bytes.Contains(knocks[0].body, []byte("12345678")) {
		t.Fatal("private continuation sent before capability discovery")
	}
}

func TestConsumerEmailCapabilityFence(t *testing.T) {
	for _, action := range []string{"enroll", "email_verify"} {
		for _, capability := range []any{nil, false, true, "true"} {
			t.Run(action+"/"+fmt.Sprint(capability), func(t *testing.T) {
				fixture := newCRIDLinkFixture(t)
				key, err := ecdh.X25519().GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				client, err := NewConsumerEnrollmentClient(fixture.crid, key.Bytes(), fixture.cfg)
				if err != nil {
					t.Fatal(err)
				}
				calls := 0
				fixture.peer.respondWith(func(_ cridLinkKnock) cridLinkAnswer {
					calls++
					replyAction := "info"
					data := map[string]any{"crid": fixture.crid, "policy": ConsumerAccessPolicy{Mode: "email_capture", Version: 1}, "origin": fixture.cfg.CRIDLink.LinkOrigin, "relying_party_id": "qurl.link", "server_time": int64(1791689400)}
					if capability != nil {
						data["email_access_supported"] = capability
					}
					if calls > 1 {
						replyAction = action
						data = map[string]any{"status": "active"}
					}
					raw, err := json.Marshal(map[string]any{"errCode": "52609", "redirectInfo": map[string]any{"version": 1, "action": replyAction, "data": data}})
					if err != nil {
						t.Fatal(err)
					}
					return cridLinkAnswer{replyType: relayknock.TypeACK, body: raw}
				})
				operation := ConsumerEnrollmentOperation{Action: action, EnrollmentReference: "private-email-reference", VerificationCode: "12345678", AdmissionPublicKey: "private-admission-key"}
				if action == "enroll" {
					operation.Input = &ConsumerEnrollmentInput{Proof: ConsumerProof{CredentialKind: "email", Email: "private@example.test", DiscloseEmail: true}}
				}
				_, err = client.Exchange(t.Context(), operation)
				knocks := fixture.peer.seen()
				if capability == true {
					if err != nil || len(knocks) != 2 {
						t.Fatalf("supported email operation failed: %v", err)
					}
					if !bytes.Equal(knocks[0].devicePub, key.PublicKey().Bytes()) || !bytes.Equal(knocks[0].devicePub, knocks[1].devicePub) {
						t.Fatal("email claim changed the consumer peer")
					}
				} else {
					if err == nil || len(knocks) != 1 {
						t.Fatal("email operation was sent without support")
					}
					if capability == nil || capability == false {
						if !errors.Is(err, ErrCRIDLinkUnavailable) {
							t.Fatalf("wrong unsupported error: %v", err)
						}
					} else if !errors.Is(err, ErrCRIDLinkProtocol) {
						t.Fatalf("malformed capability did not fail the protocol check: %v", err)
					}
				}
				for _, secret := range []string{"private-email-reference", "12345678", "private-admission-key", "private@example.test"} {
					if bytes.Contains(knocks[0].body, []byte(secret)) {
						t.Fatal("email secret reached discovery")
					}
				}
			})
		}
	}
}

func TestConsumerEnrollmentKeepsPeerAndRejectsMismatchedAction(t *testing.T) {
	fixture := newCRIDLinkFixture(t)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewConsumerEnrollmentClient(fixture.crid, key.Bytes(), fixture.cfg)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	fixture.peer.respondWith(func(_ cridLinkKnock) cridLinkAnswer {
		calls++
		action := "info"
		data := map[string]any{"crid": fixture.crid, "policy": ConsumerAccessPolicy{Mode: "review", Version: 1}, "origin": fixture.cfg.CRIDLink.LinkOrigin, "relying_party_id": "qurl.link", "server_time": int64(1791689400)}
		if calls > 1 {
			action = "verify"
			data = map[string]any{"status": "active"}
		}
		raw, err := json.Marshal(map[string]any{"errCode": "52609", "redirectInfo": map[string]any{"version": 1, "action": action, "data": data}})
		if err != nil {
			t.Fatal(err)
		}
		return cridLinkAnswer{replyType: relayknock.TypeACK, body: raw}
	})
	_, err = client.Exchange(t.Context(), ConsumerEnrollmentOperation{Action: "status", EnrollmentReference: strings.Repeat("a", 32)})
	if !errors.Is(err, ErrCRIDLinkProtocol) {
		t.Fatalf("mismatched action accepted: %v", err)
	}
	knocks := fixture.peer.seen()
	if len(knocks) != 2 || !bytes.Equal(knocks[0].devicePub, key.PublicKey().Bytes()) || !bytes.Equal(knocks[0].devicePub, knocks[1].devicePub) {
		t.Fatal("consumer peer changed during enrollment")
	}
}

func TestConsumerAdmissionRejectsClaimsForAnotherLeafBeforeOpening(t *testing.T) {
	fixture := newCRIDLinkFixture(t)
	peer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewConsumerEnrollmentClient(fixture.crid, peer.Bytes(), fixture.cfg)
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := fragmentFromLink(fixture.link)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	fixture.peer.respondWith(func(_ cridLinkKnock) cridLinkAnswer {
		calls++
		action := "info"
		data := map[string]any{"crid": fixture.crid, "policy": ConsumerAccessPolicy{Mode: "keys", Version: 1}, "origin": fixture.cfg.CRIDLink.LinkOrigin, "relying_party_id": "qurl.link", "server_time": int64(1791689400)}
		if calls > 1 {
			action = "mint"
			data = map[string]any{"crid": fixture.crid, "claims_b64": fragment.ClaimsB64, "sig_b64": fragment.SigB64}
		}
		raw, err := json.Marshal(map[string]any{"errCode": "52609", "redirectInfo": map[string]any{"version": 1, "action": action, "data": data}})
		if err != nil {
			t.Fatal(err)
		}
		return cridLinkAnswer{replyType: relayknock.TypeACK, body: raw}
	})
	admission, err := client.MintAdmission(t.Context(), strings.Repeat("a", 32), leaf.Bytes())
	if admission != nil || !errors.Is(err, ErrInvalidAPIResponse) {
		t.Fatalf("wrong leaf claims accepted: %v", err)
	}
	if len(fixture.peer.seen()) != 2 {
		t.Fatal("unverified claims reached admission")
	}
	private, err := base64.RawURLEncoding.DecodeString(fragment.Secret.QurlUserPrivateKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	admission, err = client.MintAdmission(t.Context(), strings.Repeat("a", 32), private)
	if err != nil || admission == nil {
		t.Fatalf("matching leaf refused: %v", err)
	}
	raw, err := json.Marshal(admission)
	if err != nil || string(raw) != "{}" {
		t.Fatal("admission exposes leaf capability through JSON")
	}
	if strings.Contains(admission.String(), fragment.Secret.QurlUserPrivateKeyB64) {
		t.Fatal("admission log exposes key")
	}
}

func TestConsumerDiscoverablePasskeyCapabilityFence(t *testing.T) {
	for _, capability := range []any{nil, false, true, "true"} {
		t.Run(fmt.Sprint(capability), func(t *testing.T) {
			fixture := newCRIDLinkFixture(t)
			key, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			client, err := NewConsumerEnrollmentClient(fixture.crid, key.Bytes(), fixture.cfg)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			fixture.peer.respondWith(func(_ cridLinkKnock) cridLinkAnswer {
				calls++
				action := "info"
				data := map[string]any{"crid": fixture.crid, "policy": ConsumerAccessPolicy{Mode: "keys", Version: 1}, "origin": fixture.cfg.CRIDLink.LinkOrigin, "relying_party_id": "qurl.link", "server_time": int64(1791689400)}
				if capability != nil {
					data["discoverable_passkeys"] = capability
				}
				if calls > 1 {
					action = "prove"
					data = map[string]any{"status": "active"}
				}
				raw, marshalErr := json.Marshal(map[string]any{"errCode": "52609", "redirectInfo": map[string]any{"version": 1, "action": action, "data": data}})
				if marshalErr != nil {
					t.Fatal(marshalErr)
				}
				return cridLinkAnswer{replyType: relayknock.TypeACK, body: raw}
			})
			_, err = client.Exchange(t.Context(), ConsumerEnrollmentOperation{Action: "prove", Input: &ConsumerEnrollmentInput{AssertionCredentialID: "selected-credential"}})
			if capability == true {
				if err != nil || len(fixture.peer.seen()) != 2 {
					t.Fatalf("supported discovery failed: %v", err)
				}
			} else {
				if err == nil || len(fixture.peer.seen()) != 1 {
					t.Fatal("selected credential sent without support")
				}
				if bytes.Contains(fixture.peer.seen()[0].body, []byte("selected-credential")) {
					t.Fatal("credential leaked during discovery")
				}
			}
		})
	}
}

func TestConsumerEmailDomainDiscovery(t *testing.T) {
	fixture := newCRIDLinkFixture(t)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewConsumerEnrollmentClient(fixture.crid, key.Bytes(), fixture.cfg)
	if err != nil {
		t.Fatal(err)
	}
	data := map[string]any{"crid": fixture.crid, "policy": ConsumerAccessPolicy{Mode: "email_domain", Version: 1, EmailDomain: "layerv.ai"}, "origin": fixture.cfg.CRIDLink.LinkOrigin, "relying_party_id": "qurl.link", "server_time": int64(1791689400), "email_access_supported": true}
	raw, err := json.Marshal(map[string]any{"errCode": "52609", "redirectInfo": map[string]any{"version": 1, "action": "info", "data": data}})
	if err != nil {
		t.Fatal(err)
	}
	fixture.peer.respond(cridLinkAnswer{replyType: relayknock.TypeACK, body: raw})
	if _, err := client.Exchange(t.Context(), ConsumerEnrollmentOperation{Action: "info"}); err != nil {
		t.Fatalf("email-domain discovery failed: %v", err)
	}
	if len(fixture.peer.seen()) != 1 {
		t.Fatal("discovery made an unexpected private request")
	}
}

func TestDefaultDeploymentConfigForEnrollment(t *testing.T) {
	t.Setenv(EnvDeploymentPath, "")
	cfg, err := DefaultDeploymentConfig()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = NewConsumerEnrollmentClient(newCRIDLinkFixture(t).crid, key.Bytes(), cfg); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvDeploymentPath, t.TempDir()+"/missing")
	if _, err = DefaultDeploymentConfig(); err == nil {
		t.Fatal("missing override must not fall back to embedded trust")
	}
}

func TestInvitationDelegationConfirmation(t *testing.T) {
	base := ConsumerAccessPolicy{Mode: "invite_only", Version: 1}
	off, on := base, base
	off.AllowDelegation, on.AllowDelegation = new(false), new(true)
	if base.ConfirmsDefinition(off) || on.ConfirmsDefinition(off) || off.ConfirmsDefinition(on) || !on.ConfirmsDefinition(base) || !off.ConfirmsDefinition(base) || off.Equal(base) {
		t.Fatal("delegation mismatch")
	}
	opt := WithConsumerAccess(off)
	*off.AllowDelegation = true
	raw, err := json.Marshal(opt.policy)
	if err != nil || !bytes.Contains(raw, []byte(`"allow_delegation":false`)) {
		t.Fatal("lost explicit false")
	}
	off.Mode = "keys"
	if off.Validate() == nil {
		t.Fatal("accepted delegation outside invite-only")
	}
}
