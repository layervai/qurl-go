package qurl_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"time"

	"github.com/layervai/qurl-go/qurl"
)

const exampleCRID = "ahpviqz46qwcvx56glfatm3p3ooccwfcf2it4sdgjervwdkapykw3o3qdq2a"

const exampleResourcePublicKey = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2cTVv5_3eeYCcLLq5ROYCqcmY50HiKZ9ATglIkPnCji1E_S63UMtXba1moR8-Q6EV7oM6zwwh9_j2CDujzXvLA"

func Example() {
	client, err := qurl.OpenClient()
	if err != nil {
		panic(err)
	}

	resource, err := client.ProtectURL(context.Background(), "https://internal.example.com/dashboard",
		qurl.WithName("Team dashboard"))
	if err != nil {
		panic(err)
	}

	portal, err := resource.CreatePortal(context.Background(), qurl.ValidFor(5*time.Minute))
	if err != nil {
		panic(err)
	}

	fmt.Println(portal.Link)
}

func ExampleResourceHandle_AuthorizeContentRequest() {
	ctx := context.Background()
	handle, err := qurl.EnterPortal(ctx, "https://example.qurl.site/q/example")
	if err != nil {
		panic(err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, handle.ResourceURL, nil)
	if err != nil {
		panic(err)
	}
	if err := handle.AuthorizeContentRequest(req); err != nil {
		panic(err)
	}
	client := &http.Client{
		// Keep Jar nil so it cannot append a second qurl_vsession cookie after
		// AuthorizeContentRequest runs.
		CheckRedirect: handle.CheckContentRedirect,
	}
	resp, err := client.Do(req)
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
}

func ExamplePortalOpener() {
	ctx := context.Background()
	opener, err := qurl.NewPortalOpener("https://qurl.link/#qv2t1.example")
	if err != nil {
		panic(err)
	}
	if err := opener.Start(ctx); err != nil {
		panic(err)
	}
	defer opener.Close()

	// Pass raw path segments. DoDescendant escapes each segment before use.
	resp, err := opener.DoDescendant(ctx, []string{"binding_123"}, func(target *url.URL) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodPost, target.String(), http.NoBody)
	}, qurl.RejectPortalRedirects())
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
}

func ExampleClient_ProtectURL() {
	client, err := qurl.OpenClient()
	if err != nil {
		panic(err)
	}

	resource, err := client.ProtectURL(context.Background(),
		"https://internal.example.com/dashboard",
		qurl.WithName("Admin dashboard"),
		qurl.WithAlias("dev-dashboard"),
	)
	if err != nil {
		panic(err)
	}

	fmt.Println(resource.CRID)
}

func ExampleWithPrivate() {
	client, err := qurl.OpenClient()
	if err != nil {
		panic(err)
	}

	// State privacy instead of relying on the default, which is not the same
	// on every service version.
	resource, err := client.ProtectURL(context.Background(),
		"https://status.example.com/",
		qurl.WithName("Status page"),
		qurl.WithPrivate(false),
	)
	if err != nil {
		panic(err)
	}

	// Private is nil when the service did not say; nil is not false.
	fmt.Println(resource.CRID, resource.Private != nil && !*resource.Private)
}

func ExampleClient_CreatePortal() {
	for _, lifetime := range []string{`,"expires_in_seconds":60`, ``} {
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"data":{"resource_id":%q,"crid":%q,"qurl_link":"https://qurl.link/at_example","target_path":"/api/detect"%s}}`, exampleResourcePublicKey, exampleCRID, lifetime)
		}))
		client, err := qurl.NewClient(qurl.BearerToken("lv_example_only"), qurl.WithBaseURL(api.URL))
		if err != nil {
			panic(err)
		}
		portal, err := client.ResourceByCRID(exampleCRID).CreatePortal(context.Background(),
			qurl.ValidFor(time.Hour), qurl.WithLabel("Alice"), qurl.WithTargetPath("/api/detect"))
		api.Close()
		if err != nil {
			panic(err)
		}
		// A scoped mint returns the recorded path. Older servers leave lifetime unknown.
		if portal.ExpiresInSeconds == nil {
			fmt.Println(*portal.TargetPath, "lifetime unknown")
		} else {
			fmt.Println(*portal.TargetPath, "lifetime seconds:", *portal.ExpiresInSeconds)
		}
	}
	// Output:
	// /api/detect lifetime seconds: 60
	// /api/detect lifetime unknown
}

func ExampleClient_RevokePortal() {
	client, err := qurl.OpenClient()
	if err != nil {
		panic(err)
	}

	portal, err := client.ResourceByCRID(exampleCRID).CreatePortal(context.Background(), qurl.ValidFor(time.Hour))
	if err != nil {
		panic(err)
	}

	// Revoke by the two ids the create call returned. Revoking a portal that
	// is no longer active fails with ErrPortalRevoked.
	err = client.RevokePortal(context.Background(), portal.CRID, portal.QURLID)
	if err != nil {
		panic(err)
	}
}

func ExampleResolveRegisteredAgentConnectorResource() {
	ctx := context.Background()
	store, err := qurl.OpenFileAgentState("/var/lib/layerv/qurl/agent-state.json")
	if err != nil {
		panic(err)
	}
	defer store.Close()
	_, binding, err := qurl.ConnectAgentRuntime(ctx, store, qurl.WithAgentRuntimeOfflineOpen())
	if err != nil {
		panic(err)
	}
	defer binding.Destroy()
	request, err := qurl.NewNativeConnectorResourceRequest("prod-dashboard", "")
	if err != nil {
		panic(err)
	}
	result, err := qurl.ResolveRegisteredAgentConnectorResource(ctx, binding, request)
	if err != nil {
		panic(err)
	}

	fmt.Println(
		result.Resource.CRID,
		result.Resource.ConnectorRoutingID,
		result.Resource.KnockResourceID,
		result.FoundExisting,
	)
}

func ExampleClient_RegisteredAgentResourceHTTPDoer() {
	ctx := context.Background()
	store, err := qurl.OpenFileAgentState("/var/lib/layerv/qurl/agent-state.json")
	if err != nil {
		panic(err)
	}
	defer store.Close()
	client, err := qurl.OpenRegisteredAgent(ctx, store)
	if err != nil {
		panic(err)
	}
	doer, err := client.RegisteredAgentResourceHTTPDoer()
	if err != nil {
		panic(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.layerv.ai/v1/resources", nil)
	if err != nil {
		panic(err)
	}
	resp, err := doer.Do(req)
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
}

func ExamplePrepareLiveNativeSessionOperation() {
	ctx := context.Background()
	store, err := qurl.OpenFileAgentState("/var/lib/layerv/qurl/agent-state.json")
	if err != nil {
		panic(err)
	}
	defer store.Close()
	_, binding, err := qurl.ConnectAgentRuntime(ctx, store)
	if err != nil {
		panic(err)
	}
	defer binding.Destroy()
	privateKey := binding.TakeDeviceStaticPrivateKey()
	defer clear(privateKey)
	request, err := qurl.NewNativeConnectorResourceRequest("prod-dashboard", "")
	if err != nil {
		panic(err)
	}
	connector, err := qurl.ResolveRegisteredAgentConnectorResource(ctx, binding, request)
	if err != nil {
		panic(err)
	}
	runID, err := qurl.NewCycleRunID()
	if err != nil {
		panic(err)
	}
	now := time.Now().UTC()
	operation, recoveryEndpoint, err := qurl.PrepareLiveNativeSessionOperation(ctx, binding, privateKey,
		qurl.NativeSessionOperationInput{
			PreparedAtMillis: now.UnixMilli(), ExpiresAtMillis: now.Add(20 * time.Minute).UnixMilli(),
			OwnerID:             "account-owner",
			ProtectedResourceID: connector.Resource.ResourcePublicKey, ResourceID: connector.Resource.KnockResourceID,
			RunAttempt: 1, RunID: runID,
		})
	if err != nil {
		panic(err)
	}
	recordJSON, err := json.Marshal(struct {
		Operation        *qurl.NativeSessionOperation `json:"operation"`
		RecoveryEndpoint qurl.NHPUDPEndpoint          `json:"recovery_endpoint"`
	}{Operation: operation, RecoveryEndpoint: recoveryEndpoint})
	if err != nil {
		panic(err)
	}

	// Atomically persist recordJSON before passing operation to
	// KnockRegisteredAgent. Restore its recovery endpoint and pass the decoded
	// endpoint to RecoverNativeSessionOperation after an ambiguous result. If
	// recovery returns NativeSessionOperationUnexpectedAdmissionError, its
	// nonnil result carries UnexpectedAdmission; persist that receipt as MAPPED
	// before retrying recovery.
	_ = recordJSON
}

func ExampleClient_ShareResource() {
	client, err := qurl.OpenClient()
	if err != nil {
		panic(err)
	}

	// Address the resource by its CRID. The CRID is safe to paste anywhere; the share link is
	// the secret. Open it with EnterPortalForCRID and the same expected CRID.
	// Keep the default link lifetime, but limit each admitted session to five minutes.
	share, err := client.ShareResource(context.Background(), exampleCRID, &qurl.ShareResourceOptions{SessionDuration: 5 * time.Minute})
	if err != nil {
		panic(err)
	}
	// Verify the signed link against the independently held CRID before sharing.
	if err := qurl.VerifyPortalLink(context.Background(), share.Link, exampleCRID); err != nil {
		panic(err)
	}

	// Keep QURLID to revoke this one link later, without disturbing the
	// resource's others: client.RevokePortal(ctx, resourceCRID, share.QURLID).
	// Like Link, it is not retrievable after this call.
	fmt.Println(share.Link, share.QURLID)
}

func ExampleClient_Publisher() {
	client, err := qurl.OpenClient()
	if err != nil {
		panic(err)
	}

	// The profile the service attaches to this owner's shared resources.
	publisher, err := client.Publisher(context.Background())
	if err != nil {
		panic(err)
	}

	// The name is self-declared text: %q quotes it and escapes control
	// characters. Always show the verification status beside it.
	fmt.Printf("%q verified=%t\n", publisher.Name, publisher.Verified)
}

func ExampleClient_SetPublisherName() {
	client, err := qurl.OpenClient()
	if err != nil {
		panic(err)
	}

	// Setting a name does not verify the publisher. An empty name removes it.
	publisher, err := client.SetPublisherName(context.Background(), "Acme Docs")
	if err != nil {
		panic(err)
	}

	fmt.Printf("%q verified=%t\n", publisher.Name, publisher.Verified)
}

func ExampleClient_SaveAccessRules() {
	client, err := qurl.OpenClient()
	if err != nil {
		panic(err)
	}

	// Save against the version just read; a concurrent edit returns
	// ErrAccessRulesConflict, so read again and merge.
	rules, err := client.AccessRules(context.Background())
	if err != nil {
		panic(err)
	}
	// A new rule needs a fresh lowercase UUID of its own.
	rules.Items = append(rules.Items, qurl.AccessRule{
		ID: "0b7e1c2a-4f5d-4e6a-9b8c-1d2e3f4a5b6c", Name: "People who pay", Mode: "contract", ContractID: "docs",
		Payment: &qurl.AccessRulePayment{PriceID: "price_1PqA2b3C4d5E6f7G", AccessSeconds: 30 * 24 * 3600},
	})
	saved, err := client.SaveAccessRules(context.Background(), qurl.AccessRulesUpdate{Version: rules.Version, Items: rules.Items})
	if err != nil {
		panic(err)
	}

	fmt.Println(saved.Version)
}

// A publisher name is chosen by whoever owns the resource, so display it as
// untrusted text and never without its verification status.
func ExamplePublisher() {
	// As it might arrive on a ShareLink: a name carrying a terminal escape.
	publisher := qurl.Publisher{Name: "Acme Docs\x1b[2K"}

	status := "UNVERIFIED (self-declared name)"
	if publisher.Verified {
		status = "verified"
	}
	// %q quotes the name and escapes control and other non-printing characters.
	fmt.Printf("Publisher: %q - %s\n", publisher.Name, status)
	// Output: Publisher: "Acme Docs\x1b[2K" - UNVERIFIED (self-declared name)
}

func ExampleOpenClient() {
	client, err := qurl.OpenClient()
	if err != nil {
		panic(err)
	}

	resource, err := client.ProtectURL(context.Background(), "https://internal.example.com/dashboard",
		qurl.WithName("Team dashboard"))
	if err != nil {
		panic(err)
	}
	_, err = resource.CreatePortal(context.Background(), qurl.ValidFor(5*time.Minute))
	if err != nil {
		panic(err)
	}
}

func ExampleNewClient() {
	credentialFromProtectedState := "lv_test_from_protected_state"
	credentials := qurl.CredentialProviderFunc(func(_ context.Context, req *http.Request) error {
		req.Header.Set("Authorization", "Bearer "+credentialFromProtectedState)
		return nil
	})
	client, err := qurl.NewClient(credentials)
	if err != nil {
		panic(err)
	}

	resource, err := client.ProtectURL(context.Background(), "https://internal.example.com/dashboard",
		qurl.WithName("Team dashboard"))
	if err != nil {
		panic(err)
	}
	_, err = resource.CreatePortal(context.Background(), qurl.ValidFor(5*time.Minute))
	if err != nil {
		panic(err)
	}
}

// ExampleWithAgentRuntimeHeadlessEnrollment shows the escape hatch: a runtime
// with no mailbox at all, enrolling with a pre-issued credential and no code.
// Prefer the default OTP path whenever some address can receive the code.
func ExampleWithAgentRuntimeHeadlessEnrollment() {
	ctx := context.Background()
	store, err := qurl.OpenFileAgentState("/var/lib/layerv/qurl/agent-state.json")
	if err != nil {
		panic(err)
	}
	defer store.Close()
	_, binding, err := qurl.ConnectAgentRuntime(ctx, store,
		qurl.WithAgentRuntimeEnrollmentCredential(enrollmentCredentialFromInstaller()),
		qurl.WithAgentRuntimeMetadata("connector-host", "1.0.0"),
		qurl.WithAgentRuntimeHeadlessEnrollment(),
	)
	if err != nil {
		panic(err)
	}
	defer binding.Destroy()
}

func ExampleRecoverAgentRuntime() {
	// Recovery is an explicit operator action after the current device API key
	// has been deliberately revoked. Both lifecycle legs use authenticated NHP
	// UDP; the returned Client alone uses HTTPS for later resource CRUD.
	ctx := context.Background()
	store, err := qurl.OpenFileAgentState("/var/lib/layerv/qurl/agent-state.json")
	if err != nil {
		panic(err)
	}
	defer store.Close()
	hub := qurl.HubBootstrap{
		Host:               "hub.nhp.layerv.ai",
		Port:               443,
		ServerPublicKeyB64: configuredHubPublicKeyB64(),
	}
	client, binding, err := qurl.RecoverAgentRuntime(ctx, recoveryCredentialFromOperator(), store,
		qurl.WithAgentRuntimeRecoveryHub(hub),
	)
	if err != nil {
		panic(err)
	}
	defer binding.Destroy()
	_, _ = client, binding
}

func ExampleRecoverAgentRuntimeWithCredentialProvider() {
	// Resolve account authority only when validated state needs the Hub. A pure
	// cell resume or durable post-recovery assignment refresh does not ask the
	// provider for a credential.
	ctx := context.Background()
	store, err := qurl.OpenFileAgentState("/var/lib/layerv/qurl/agent-state.json")
	if err != nil {
		panic(err)
	}
	defer store.Close()
	hub := qurl.HubBootstrap{
		Host:               "hub.nhp.layerv.ai",
		Port:               443,
		ServerPublicKeyB64: configuredHubPublicKeyB64(),
	}
	client, binding, err := qurl.RecoverAgentRuntimeWithCredentialProvider(ctx, func(context.Context) (string, error) {
		return recoveryCredentialFromOperator(), nil
	}, store, qurl.WithAgentRuntimeRecoveryHub(hub))
	if err != nil {
		panic(err)
	}
	defer binding.Destroy()
	_, _ = client, binding
}

func ExampleCredentialRecoveredAssignmentRefreshRequiredError() {
	err := &qurl.CredentialRecoveredAssignmentRefreshRequiredError{AgentID: "agent-example"}
	if errors.Is(err, qurl.ErrCredentialRecoveredAssignmentRefreshRequired) {
		// The replacement credential is already durable. Resume only the
		// mandatory Hub assignment refresh with RefreshAgentRuntime.
		fmt.Println("refresh required for", err.AgentID)
	}
	// Output: refresh required for agent-example
}

func ExampleNewSealedFileAgentState() {
	// Production wrappers call a KMS/HSM/attested release API and authenticate
	// every binding field as provider encryption context. They wrap only the
	// exact 32-byte DEK supplied by the SDK, never AgentState JSON.
	var wrapper qurl.AgentStateKeyWrapper = myKMSAgentStateKeyWrapper{}
	store, err := qurl.NewSealedFileAgentState(
		"/var/lib/layerv/qurl/agent_state.sealed.json",
		"aws-kms",
		wrapper,
	)
	if err != nil {
		panic(err)
	}
	defer store.Close()
	_, binding, _ := qurl.ConnectAgentRuntime(context.Background(), store,
		qurl.WithAgentRuntimeEnrollmentCredential("lv_enrollment_AAECAwQFBgcICQoLDA0ODxAREhMUFRYX"),
		qurl.WithAgentRuntimeHub(qurl.HubBootstrap{
			Host: "hub.nhp.layerv.ai", Port: 443,
			ServerPublicKeyB64: configuredHubPublicKeyB64(),
		}),
		qurl.WithAgentRuntimeOTPProvider(readOneTimeCodeFromMailbox),
	)
	if binding != nil {
		binding.Destroy()
	}
}

type myKMSAgentStateKeyWrapper struct{}

func (myKMSAgentStateKeyWrapper) WrapKey(_ context.Context, dek []byte, binding qurl.AgentStateKeyBinding) (qurl.WrappedAgentStateKey, error) {
	if len(dek) != 32 {
		return qurl.WrappedAgentStateKey{}, fmt.Errorf("expected a 32-byte DEK")
	}
	return callKMSWrap(dek, binding)
}

func (myKMSAgentStateKeyWrapper) UnwrapKey(_ context.Context, wrapped qurl.WrappedAgentStateKey, binding qurl.AgentStateKeyBinding) ([]byte, error) {
	return callKMSUnwrap(wrapped, binding)
}

func callKMSWrap([]byte, qurl.AgentStateKeyBinding) (qurl.WrappedAgentStateKey, error) {
	return qurl.WrappedAgentStateKey{}, errors.New("example KMS adapter")
}

func callKMSUnwrap(qurl.WrappedAgentStateKey, qurl.AgentStateKeyBinding) ([]byte, error) {
	return nil, errors.New("example KMS adapter")
}

func configuredHubPublicKeyB64() string         { return "configured-padded-base64-x25519-key" }
func enrollmentCredentialFromInstaller() string { return "configured-enrollment-credential" }

// readOneTimeCodeFromMailbox stands in for whatever reads the mailbox the code
// was sent to. The challenge carries only bounded, non-secret context.
func readOneTimeCodeFromMailbox(ctx context.Context, challenge qurl.AgentOTPChallenge) (string, error) {
	_, _ = ctx, challenge
	return "12345678", nil
}
func recoveryCredentialFromOperator() string { return "configured-qurl-agent-recovery-credential" }

func ExampleConnectAgentRuntime() {
	// One call on every start. It enrolls the first time, resumes an interrupted
	// enrollment, and afterwards returns the existing registration — renewing an
	// expired lease and following any relocation without being asked.
	//
	// Enrollment and lease renewal use the production Hub trust root embedded
	// in the SDK. For sandbox or a custom deployment, set QURL_DEPLOYMENT or
	// pass WithAgentRuntimeHub. A completed registration with a live lease
	// reopens without a Hub exchange.
	ctx := context.Background()
	store, err := qurl.OpenFileAgentState("/var/lib/layerv/qurl/agent-state.json")
	if err != nil {
		panic(err)
	}
	defer store.Close()
	// Enrollment defaults to the emailed one-time code, so a runtime that can
	// reach its mailbox supplies a provider. Later starts never use either.
	_, binding, err := qurl.ConnectAgentRuntime(ctx, store,
		qurl.WithAgentRuntimeEnrollmentCredential(enrollmentCredentialFromInstaller()),
		qurl.WithAgentRuntimeOTPProvider(readOneTimeCodeFromMailbox),
		qurl.WithAgentRuntimeMetadata("connector-host", "1.0.0"),
	)
	if err != nil {
		panic(err)
	}
	defer binding.Destroy()
	request, err := qurl.NewNativeConnectorResourceRequest("prod-dashboard", "")
	if err != nil {
		panic(err)
	}
	connector, err := qurl.ResolveRegisteredAgentConnectorResource(ctx, binding, request)
	if err != nil {
		panic(err)
	}
	devicePrivateKey := binding.TakeDeviceStaticPrivateKey()
	defer clear(devicePrivateKey)
	runID, err := qurl.NewCycleRunID()
	if err != nil {
		panic(err)
	}
	admission, err := qurl.KnockRegisteredAgent(ctx, binding, devicePrivateKey,
		connector.Resource.KnockResourceID,
		qurl.NativeKnockOptions{ProtectedResourceID: exampleResourcePublicKey, RunID: runID, RunAttempt: 1},
	)
	if err != nil {
		panic(err)
	}
	fmt.Println(admission.ResourceHost)

	// After this exact serving session has stopped and drained, retire it while
	// the device key and opaque in-memory receipt are still available. Retry an
	// ambiguous retirement with the same receipt; defer clears the key only
	// after this lifecycle operation finishes.
	if _, err := qurl.RetireRegisteredAgentSession(ctx, binding, devicePrivateKey, admission.SessionReceipt); err != nil {
		panic(err)
	}
}

// ExampleResource_qurlCount distinguishes an unknown count from a real zero.
func ExampleResource_qurlCount() {
	for _, payload := range []string{`{}`, `{"qurl_count":0}`, `{"qurl_count":3}`} {
		var resource qurl.Resource
		if err := json.Unmarshal([]byte(payload), &resource); err != nil {
			panic(err)
		}
		if resource.QURLCount == nil {
			fmt.Println("qURLs: unknown")
		} else {
			fmt.Println("qURLs:", *resource.QURLCount)
		}
	}
	// Output:
	// qURLs: unknown
	// qURLs: 0
	// qURLs: 3
}

func ExampleAnonymousEnrollmentCredential() {
	credential, err := qurl.AnonymousEnrollmentCredential(context.Background(), qurl.AgentEnrollmentCredentialRequest{
		AgentID:      "anonymous-device",
		PublicKeyB64: "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=",
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(credential)
	// Supply this provider to ConnectAgentRuntime with
	// WithAgentRuntimeEnrollmentCredentialProvider and WithAgentRuntimeHeadlessEnrollment.

	// Output: lv_live_NEQgOQ806WZu0yxqK0jVSCmdwi4QyJb1w2hC38wJGao
}

func ExampleClient_UpdatePreview() {
	client, err := qurl.OpenClient()
	if err != nil {
		panic(err)
	}
	ctx := context.Background()
	current, err := client.Preview(ctx, exampleCRID)
	if err != nil {
		panic(err)
	}
	text := "A guide to our API"
	_, err = client.UpdatePreview(ctx, exampleCRID, qurl.PreviewPatch{Revision: current.Revision, Description: &text})
	if err != nil {
		panic(err)
	}
}

func ExampleClient_CreatePublisherStripePrice() {
	client, err := qurl.OpenClient()
	if err != nil {
		panic(err)
	}
	// The publisher has already connected Stripe. Create a $5 monthly price.
	price, err := client.CreatePublisherStripePrice(context.Background(), "Reports API", 500, "month")
	if err != nil {
		panic(err)
	}
	fmt.Println(price.PriceID)
}

func ExampleClient_MatchPublisherStripePrice() {
	client, err := qurl.OpenClient()
	if err != nil {
		panic(err)
	}
	// Check the price that the resource policy already uses.
	price, err := client.MatchPublisherStripePrice(context.Background(), "Reports API", 500, "month", "price_current")
	if err != nil {
		panic(err)
	}
	fmt.Println(price.PriceID)
}

func ExampleWithMaxResponseBodyBytes() {
	client, err := qurl.NewClient(qurl.BearerToken("lv_example"), qurl.WithMaxResponseBodyBytes(16<<20))
	if err != nil {
		panic(err)
	}
	fmt.Println(client != nil)
	// Output: true
}

func ExampleConsumerAccessPolicy_Validate() {
	policy := qurl.ConsumerAccessPolicy{Mode: "email_domain", Version: 1, EmailDomain: "example.com", AllowedEmails: []string{"Partner@outside.example"}}
	fmt.Println(policy.Validate())
	// Output: <nil>
}

func ExampleConsumerAccessPolicy_SameDefinition() {
	sent := qurl.ConsumerAccessPolicy{Mode: "review", Version: 1, ApprovalExpiresIn: "1w"}
	stored := qurl.ConsumerAccessPolicy{Mode: "review", Version: 2, ApprovalExpiresIn: "7d"}
	fmt.Println(sent.SameDefinition(stored), sent.Equal(stored))
	// Output: true false
}

func ExampleIsCredentialLink_shortLinks() {
	// This is a format classifier, not a signature or access check.
	fmt.Println(qurl.IsCredentialLink("https://qurl.link/#s1.HjzQ4YUb4dPBxs6pSqqdOwlnnQH5YlAAJEBRiQqmzho"))
	fmt.Println(qurl.IsCredentialLink("https://docs.example.test/guide#s1-intro"))
	// Output:
	// true
	// false
}
