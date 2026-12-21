package qurl

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/layervai/qurl-go/crid"

	"github.com/layervai/qurl-go/hybridhttp"
)

const (
	defaultAPIBaseURL        = "https://api.layerv.ai"
	defaultAPIHTTPTimeout    = 30 * time.Second
	maxAPIResponseBodyBytes  = 1 << 20
	maxAPIResponseDrainBytes = 512 << 10
	maxAPIErrorSnippetBytes  = 512
)

var defaultAPIHTTPClient = &http.Client{
	Transport:     hybridhttp.Transport{},
	Timeout:       defaultAPIHTTPTimeout,
	CheckRedirect: refuseRedirects,
}

func refuseRedirects(_ *http.Request, _ []*http.Request) error {
	// Return 3xx responses to the caller as APIError values instead of
	// forwarding credentials to a different URL.
	return http.ErrUseLastResponse
}

// DefaultIssuerStatePath is the machine-wide LayerV credential path used by
// OpenClient when no more specific credential is configured. Most applications
// should call OpenClient rather than reading this file directly.
const DefaultIssuerStatePath = "/var/lib/layerv/qurl/issuer-state.json"

// EnvAPIKey and EnvAPIKeyFile name the credential a developer already has.
//
// OpenClient used to read ONLY DefaultIssuerStatePath — a root-owned system path
// holding a hand-authored JSON document. That made the three-line issuing
// example untrue for anyone who simply holds a LayerV API key: before writing a
// line of Go they had to become root, hand-write a JSON file, and get its mode
// right. The Connector already accepted QURL_API_KEY and QURL_API_KEY_FILE; the
// SDK was the inconsistent one.
const (
	// #nosec G101 -- these are the NAMES of environment variables, not secrets.
	// gosec flags any identifier matching /API_KEY/; the values here are
	// documentation of where a caller may put a credential, and both are
	// deliberately part of the public API so integrators can reference them.
	EnvAPIKey     = "QURL_API_KEY"
	EnvAPIKeyFile = "QURL_API_KEY_FILE" // #nosec G101 -- env var name, not a secret
)

// UserIssuerStatePath is the per-user credential file, relative to the home
// directory. It is the same location the Connector installer writes with
// --token, so installing the Connector and using the SDK share one credential
// rather than each demanding their own.
const UserIssuerStatePath = ".config/qurl/token"

// resolveCredentials picks the credential in the order a developer expects, most
// specific first:
//
//  1. an explicit WithIssuerStatePath (or equivalent option)
//  2. QURL_API_KEY — the key itself, for containers and CI
//  3. QURL_API_KEY_FILE — a path, for mounted secrets that should stay on disk
//  4. ~/.config/qurl/token — what the Connector installer already wrote
//  5. /var/lib/layerv/qurl/issuer-state.json — the machine-wide default
//
// Every source is checked for existence before it is chosen, so a stale
// environment variable pointing at a deleted file falls through rather than
// failing the process with a confusing read error.
func resolveCredentials(explicitPath string) (CredentialProvider, error) {
	if explicitPath != "" {
		return FileCredentials(explicitPath), nil
	}
	if token := strings.TrimSpace(os.Getenv(EnvAPIKey)); token != "" {
		return BearerToken(token), nil
	}
	if path := strings.TrimSpace(os.Getenv(EnvAPIKeyFile)); path != "" {
		// An explicitly named file that does not exist is a configuration error,
		// not a reason to silently authenticate as somebody else.
		//
		// #nosec G304 G703 -- reading an operator-chosen path is the entire
		// purpose of QURL_API_KEY_FILE, exactly as QURL_DEPLOYMENT names a
		// deployment file. A caller who can set this variable can already set
		// anything else about the process; this Stat only decides whether to
		// use the path or fall through.
		if _, err := os.Stat(path); err != nil {
			return nil, fmt.Errorf("%w: %s=%s: %w", ErrInvalidClientConfig, EnvAPIKeyFile, path, err)
		}
		return FileCredentials(path), nil
	}
	if home, err := os.UserHomeDir(); err == nil {
		userPath := filepath.Join(home, UserIssuerStatePath)
		if _, err := os.Stat(userPath); err == nil {
			return FileCredentials(userPath), nil
		}
	}
	return FileCredentials(DefaultIssuerStatePath), nil
}

// ErrInvalidClientConfig is returned when a Client cannot be configured.
var ErrInvalidClientConfig = errors.New("qurl: invalid client config")

// ErrInvalidResourceRequest is returned before an API request when a resource
// input is invalid.
var ErrInvalidResourceRequest = errors.New("qurl: invalid resource request")

// ErrInvalidAPIResponse is returned when a successful LayerV API response is
// empty, cannot be decoded, or violates an endpoint response contract.
// Endpoint-specific methods may wrap this with a narrower response-contract
// sentinel.
var ErrInvalidAPIResponse = errors.New("qurl: invalid API response")

// ErrAPIRequestOutcomeUnknown means the API result could not be confirmed.
// For a mutation, reconcile before retrying: a transport/body failure or a
// surfaced 1xx, 3xx, or 5xx does not prove that the server rejected the write.
// The underlying APIError or transport cause remains available through errors.As.
var ErrAPIRequestOutcomeUnknown = errors.New("qurl: API request outcome unknown")

// ErrInvalidPortalRequest is returned before an API request when a portal input
// is invalid.
var ErrInvalidPortalRequest = errors.New("qurl: invalid portal request")

// ErrPortalRevoked is returned by RevokePortal when LayerV answers with the
// exact 409 "revoked" conflict: the qURL is no longer active, so there was
// nothing left to revoke. Revocation is deliberately not idempotent — the
// first revoke returns nil and every repeat surfaces this sentinel — so a
// caller that only needs the link dead can branch with errors.Is; the
// underlying *APIError remains matchable with errors.As.
var ErrPortalRevoked = errors.New("qurl: portal already revoked")

// ErrResourceNameRequired matches, with errors.Is, the *APIError LayerV
// returns (400 "name_required") when a call that creates a resource has no
// WithName, or when UpdatePreview sets an empty name. Add WithName
// and retry; nothing was written. The *APIError stays matchable with errors.As.
var ErrResourceNameRequired = errors.New("qurl: resource name required")

// ErrCredentialStateNotFound is returned when FileCredentials cannot find the
// LayerV credential file.
var ErrCredentialStateNotFound = errors.New("qurl: credential state not found")

// ErrInsecureCredentialStatePermissions is returned when file-backed issuer
// credentials are readable by group or other users.
var ErrInsecureCredentialStatePermissions = errors.New("qurl: insecure credential state permissions")

// CredentialProvider authorizes Client requests.
//
// Implement this interface with credentials loaded from protected local state,
// KMS, or a secret manager. Authorize may be called for a local validation
// request that is never sent, such as OpenClientContext's startup check, so
// providers should avoid spending one-time credentials merely because Authorize
// was invoked.
type CredentialProvider interface {
	Authorize(context.Context, *http.Request) error
}

// CredentialProviderFunc adapts a function into a CredentialProvider.
type CredentialProviderFunc func(context.Context, *http.Request) error

// Authorize calls f.
func (f CredentialProviderFunc) Authorize(ctx context.Context, req *http.Request) error {
	if f == nil {
		return fmt.Errorf("%w: nil credential provider", ErrInvalidClientConfig)
	}
	return f(ctx, req)
}

type bearerTokenCredential string

func (c bearerTokenCredential) Authorize(_ context.Context, req *http.Request) error {
	return setBearer(req, string(c))
}

// BearerToken returns a CredentialProvider backed by one bearer token.
//
// It is useful for tests and controlled tooling that already received a LayerV
// bearer credential from a protected credential path. The token is stored as a
// Go string; production services should prefer OpenClient, FileCredentials, or
// a custom provider that loads credentials from protected state.
func BearerToken(token string) CredentialProvider {
	return bearerTokenCredential(token)
}

type fileCredentialProvider struct {
	path string
}

// FileCredentials reads LayerV issuer credentials from path on every request so
// rotated local credentials are picked up without rebuilding the client. Most
// applications should use OpenClient; use FileCredentials only when wiring a
// custom runtime path. High-throughput callers that rarely rotate credentials
// can wrap it with CachedCredentials. The default favors hot-reload
// correctness over syscall minimization. The context passed to Authorize cannot
// interrupt local filesystem I/O after it has started. The file holds either a
// raw bearer token (surrounding whitespace is ignored) or, when its content
// begins with "{", a JSON object with a "bearer_token" or "authorization"
// field. If the state file contains an "authorization" field, its value is
// trusted as the raw Authorization header. Raw acceptance has a cost: any
// single-line content that does not begin with "{" becomes the bearer token
// verbatim, so a wrong-but-header-clean file surfaces as an API auth failure
// rather than a local parse error.
func FileCredentials(path string) CredentialProvider {
	return fileCredentialProvider{path: path}
}

// CachedCredentials caches a reusable Authorization header produced by provider
// for ttl. It is meant for FileCredentials and other providers whose
// Authorization value is reusable across requests. Do not wrap providers that
// sign request-specific fields or set non-Authorization headers; those providers
// should run on every request. Failed refreshes are not cached; if a provider
// keeps failing, later callers retry rather than reusing a stale error, and
// callers that were waiting on a failed refresh may each attempt the next
// refresh until one succeeds. The usual production shape is
// CachedCredentials(FileCredentials(path), ttl).
func CachedCredentials(provider CredentialProvider, ttl time.Duration) CredentialProvider {
	return newCachedCredentials(provider, ttl, time.Now)
}

func newCachedCredentials(provider CredentialProvider, ttl time.Duration, now func() time.Time) CredentialProvider {
	if now == nil {
		now = time.Now
	}
	return &cachedCredentialProvider{
		provider: provider,
		ttl:      ttl,
		now:      now,
	}
}

type cachedCredentialProvider struct {
	provider CredentialProvider
	ttl      time.Duration
	now      func() time.Time

	mu            sync.Mutex
	authorization string
	expiresAt     time.Time
	refreshDone   chan struct{}
}

func (p *cachedCredentialProvider) Authorize(ctx context.Context, req *http.Request) error {
	if err := validateContext(ctx, ErrInvalidClientConfig); err != nil {
		return err
	}
	if req == nil {
		return fmt.Errorf("%w: request must not be nil", ErrInvalidClientConfig)
	}
	if p.provider == nil {
		return fmt.Errorf("%w: credential provider must not be nil", ErrInvalidClientConfig)
	}
	if p.ttl <= 0 {
		return fmt.Errorf("%w: credential cache ttl must be positive", ErrInvalidClientConfig)
	}

	for {
		now := p.now()
		p.mu.Lock()
		if p.authorization != "" && now.Before(p.expiresAt) {
			req.Header.Set("Authorization", p.authorization)
			p.mu.Unlock()
			return nil
		}
		if p.refreshDone == nil {
			p.refreshDone = make(chan struct{})
			p.mu.Unlock()
			return p.refresh(ctx, req)
		}
		done := p.refreshDone
		p.mu.Unlock()

		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (p *cachedCredentialProvider) refresh(ctx context.Context, req *http.Request) error {
	finished := false
	defer func() {
		if !finished {
			p.finishRefresh("", false)
		}
	}()
	if err := p.provider.Authorize(ctx, req); err != nil {
		return err
	}
	authorization := req.Header.Get("Authorization")
	if strings.TrimSpace(authorization) == "" {
		return fmt.Errorf("%w: cached credential provider did not set Authorization", ErrInvalidClientConfig)
	}
	if err := validateHeaderValue(authorization, "authorization header"); err != nil {
		return err
	}
	p.finishRefresh(authorization, true)
	finished = true
	return nil
}

func (p *cachedCredentialProvider) finishRefresh(authorization string, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if ok {
		// Set the expiry after the wrapped provider returns so slow refreshes do
		// not consume the caller's full TTL while I/O is in flight.
		p.authorization = authorization
		p.expiresAt = p.now().Add(p.ttl)
	}
	done := p.refreshDone
	p.refreshDone = nil
	if done != nil {
		close(done)
	}
}

// credentialStateFormats names the accepted credential file formats in errors.
// Diagnostics must name the formats without echoing file contents or the token.
//
//nolint:gosec // G101: describes the accepted formats; contains no credential.
const credentialStateFormats = `a raw bearer token or a JSON object with "bearer_token" or "authorization"`

func (p fileCredentialProvider) Authorize(ctx context.Context, req *http.Request) error {
	if err := validateContext(ctx, ErrInvalidClientConfig); err != nil {
		return err
	}
	raw, err := readPrivateStateFile(p.path, "credential state", ErrCredentialStateNotFound, ErrInvalidClientConfig, ErrInsecureCredentialStatePermissions)
	if err != nil {
		return err
	}
	// Strip a UTF-8 byte order mark before the "{" sniff below. Editors and
	// Windows tooling prepend one silently, and it is not unicode whitespace, so
	// without this a BOM-prefixed JSON envelope would be read as a raw token.
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")))
	if len(trimmed) == 0 {
		return fmt.Errorf("%w: credential state file is empty, want %s", ErrInvalidClientConfig, credentialStateFormats)
	}
	if trimmed[0] != '{' {
		// A file that is not a JSON object holds the bearer token itself — the
		// form the Connector installer writes with --token and the usual shape
		// of a mounted QURL_API_KEY_FILE secret. setBearer serves non-file
		// callers too, so the file-specific "what may this file contain" help is
		// appended here rather than inside it.
		if err := setBearer(req, string(trimmed)); err != nil {
			return fmt.Errorf("%w, want %s", err, credentialStateFormats)
		}
		return nil
	}
	var state credentialState
	if err := json.Unmarshal(trimmed, &state); err != nil {
		return fmt.Errorf("%w: decode credential state: %w, want %s", ErrInvalidClientConfig, err, credentialStateFormats)
	}
	return state.authorize(req)
}

type credentialState struct {
	Authorization string `json:"authorization,omitempty"`
	BearerToken   string `json:"bearer_token,omitempty"`
}

func (s credentialState) authorize(req *http.Request) error {
	authorization := strings.TrimSpace(s.Authorization)
	bearer := strings.TrimSpace(s.BearerToken)
	switch {
	case authorization != "" && bearer != "":
		return fmt.Errorf("%w: credential state has both authorization and bearer_token", ErrInvalidClientConfig)
	case authorization != "":
		if err := validateHeaderValue(authorization, "authorization header"); err != nil {
			return err
		}
		req.Header.Set("Authorization", authorization)
		return nil
	case bearer != "":
		return setBearer(req, bearer)
	default:
		return fmt.Errorf("%w: credential state cannot authorize requests, want %s", ErrInvalidClientConfig, credentialStateFormats)
	}
}

func setBearer(req *http.Request, token string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return fmt.Errorf("%w: bearer token must not be empty", ErrInvalidClientConfig)
	}
	authorization := "Bearer " + token
	if err := validateHeaderValue(authorization, "bearer token"); err != nil {
		return err
	}
	req.Header.Set("Authorization", authorization)
	return nil
}

// validateExactBearerToken validates a credential without normalizing it. This
// is required for server-minted or dual-channel enrollment credentials: the
// exact bytes persisted or sent inside NHP must be the bytes authenticated over
// HTTPS, and an invalid value must never be silently repaired with TrimSpace.
func validateExactBearerToken(token, label string, errKind error) error {
	if token == "" {
		return fmt.Errorf("%w: %s must not be empty", errKind, label)
	}
	if token != strings.TrimSpace(token) {
		return fmt.Errorf("%w: %s must not contain surrounding whitespace", errKind, label)
	}
	// The token is carried verbatim in the Authorization header; the fixed
	// "Bearer " scheme prefix is all printable ASCII, so validating the raw token
	// bytes is equivalent to validating the assembled header value.
	return validateHeaderValueWithKind(token, label, errKind)
}

func validateHeaderValue(value, label string) error {
	return validateHeaderValueWithKind(value, label, ErrInvalidClientConfig)
}

func validateHeaderValueWithKind(value, label string, errKind error) error {
	for _, b := range []byte(value) {
		// Authorization credentials do not need HTAB or obs-text, so keep this
		// intentionally stricter than the generic HTTP header grammar.
		if b < 0x20 || b > 0x7e {
			return fmt.Errorf("%w: %s contains invalid header characters", errKind, label)
		}
	}
	return nil
}

// Client calls the LayerV qURL API. Protect a URL once with ProtectURL, then
// mint portals for that resource with Resource.CreatePortal.
type Client struct {
	maxResponseBodyBytes int
	credentials          CredentialProvider
	baseURL              string
	httpClient           HTTPDoer
	registered           bool
}

// ClientOption customizes a Client.
type ClientOption interface {
	applyClientOption(*clientOptions) error
}

type clientOptionFunc func(*clientOptions) error

func (f clientOptionFunc) applyClientOption(o *clientOptions) error {
	return f(o)
}

type clientOptions struct {
	maxResponseBodyBytes int
	baseURL              string
	httpClient           HTTPDoer
	issuerStatePath      string
	baseURLSource        clientOptionSource
	httpClientSource     clientOptionSource
}

type clientOptionSource uint8

const (
	clientOptionSourceUnset clientOptionSource = iota
	clientOptionSourceGeneric
	clientOptionSourceAgent
)

func claimClientOptionSource(current *clientOptionSource, next clientOptionSource, genericName, agentName string) error {
	if *current != clientOptionSourceUnset && *current != next {
		return fmt.Errorf("%w: set only one of %s or %s", ErrInvalidClientConfig, genericName, agentName)
	}
	*current = next
	return nil
}

// defaultClientOptions is the shared starting point for every option family
// that ends up configuring a resource Client, so the closed runtime-open set
// cannot drift from the generic one.
func defaultClientOptions() clientOptions {
	return clientOptions{
		baseURL:    defaultAPIBaseURL,
		httpClient: defaultAPIHTTPClient,
	}
}

func applyClientOptions(opts []ClientOption) (clientOptions, error) {
	cfg := defaultClientOptions()
	for _, opt := range opts {
		if opt == nil {
			return clientOptions{}, fmt.Errorf("%w: nil ClientOption", ErrInvalidClientConfig)
		}
		if err := opt.applyClientOption(&cfg); err != nil {
			return clientOptions{}, err
		}
	}
	return cfg, nil
}

// WithBaseURL points the client at a non-default LayerV API origin. Most
// applications do not need this.
func WithBaseURL(rawURL string) ClientOption {
	return clientOptionFunc(func(o *clientOptions) error {
		if err := validateHTTPSOrLoopbackURL(rawURL, "base URL", ErrInvalidClientConfig); err != nil {
			return err
		}
		if err := claimClientOptionSource(&o.baseURLSource, clientOptionSourceGeneric, "WithBaseURL", "WithAgentClientBaseURL"); err != nil {
			return err
		}
		o.baseURL = strings.TrimRight(rawURL, "/")
		return nil
	})
}

// WithHTTPClient injects the HTTP client used for API requests. Without this
// option, the SDK uses a shared client with a 30-second timeout and no redirect
// following; injected clients own their own timeout and redirect behavior. Callers
// can still set shorter per-call deadlines on ctx.
func WithHTTPClient(client HTTPDoer) ClientOption {
	return clientOptionFunc(func(o *clientOptions) error {
		if client == nil {
			return fmt.Errorf("%w: HTTP client must not be nil", ErrInvalidClientConfig)
		}
		if err := claimClientOptionSource(&o.httpClientSource, clientOptionSourceGeneric, "WithHTTPClient", "WithAgentClientHTTPClient"); err != nil {
			return err
		}
		o.httpClient = client
		return nil
	})
}

// WithIssuerStatePath makes OpenClient/OpenClientContext read LayerV issuer
// credentials from path while preserving their eager startup validation. Most
// applications should use the default state path created by LayerV setup.
func WithIssuerStatePath(path string) ClientOption {
	return clientOptionFunc(func(o *clientOptions) error {
		if strings.TrimSpace(path) == "" {
			return fmt.Errorf("%w: issuer state path must not be empty", ErrInvalidClientConfig)
		}
		o.issuerStatePath = path
		return nil
	})
}

// NewClient returns a qURL API client backed by a credential provider. It
// validates built-in bearer credentials immediately, but does not eagerly
// authorize arbitrary providers; custom provider errors surface on the request
// that uses them. Use OpenClientContext when startup code needs eager validation
// for LayerV's default file-backed issuer credential.
func NewClient(provider CredentialProvider, opts ...ClientOption) (*Client, error) {
	if provider == nil {
		return nil, fmt.Errorf("%w: credential provider must not be nil", ErrInvalidClientConfig)
	}
	cfg, err := applyClientOptions(opts)
	if err != nil {
		return nil, err
	}
	if cfg.issuerStatePath != "" {
		return nil, fmt.Errorf("%w: WithIssuerStatePath is only valid with OpenClient", ErrInvalidClientConfig)
	}
	if err := validateClientCredentialProvider(provider, cfg.baseURL); err != nil {
		return nil, err
	}
	return &Client{
		credentials:          provider,
		baseURL:              cfg.baseURL,
		httpClient:           cfg.httpClient,
		maxResponseBodyBytes: cfg.maxResponseBodyBytes,
	}, nil
}

// OpenClient returns a qURL API client using the default LayerV credential.
// It eagerly checks that the local credential source can authorize a request;
// it does not call the LayerV API until the returned client is used. Use
// OpenClientContext when startup code needs to bound that eager check. Use
// WithIssuerStatePath only when LayerV setup wrote issuer state to a non-default
// path.
func OpenClient(opts ...ClientOption) (*Client, error) {
	return OpenClientContext(context.Background(), opts...)
}

// OpenClientContext is OpenClient with a context for the eager credential
// authorization check. The check authorizes a synthetic request that is never
// sent, so credential code should not spend one-time material during Authorize.
// File-backed credentials are read once for this startup check and then read
// again on each real request so local rotations are observed.
// For file-backed credentials, the context can cancel before the request is
// built or while custom credential code runs, but it cannot interrupt a local
// filesystem read once it has started.
func OpenClientContext(ctx context.Context, opts ...ClientOption) (*Client, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: context must not be nil", ErrInvalidClientConfig)
	}
	cfg, err := applyClientOptions(opts)
	if err != nil {
		return nil, err
	}
	provider, err := resolveCredentials(cfg.issuerStatePath)
	if err != nil {
		return nil, err
	}
	client := &Client{
		credentials:          provider,
		baseURL:              cfg.baseURL,
		httpClient:           cfg.httpClient,
		maxResponseBodyBytes: cfg.maxResponseBodyBytes,
	}
	if err := validateCredentials(ctx, provider, client.baseURL); err != nil {
		return nil, err
	}
	return client, nil
}

// Resource is a protected target registered in the LayerV qURL Platform. Fields
// are exported for inspection and JSON persistence; CreatePortal reads CRID at
// call time, and JSON cannot preserve the unexported client binding. Use
// ResourceByCRID for a new handle instead of mutating or round-tripping a bound
// one.
type Resource struct {
	ConsumerAccess *ConsumerAccessPolicy `json:"consumer_access,omitempty"`
	client         *Client

	// CRID is the public resource locator. Public keys are verification data.
	CRID string `json:"crid"`
	// ResourcePublicKey is canonical unpadded-base64url P-256 DER SPKI verification data.
	ResourcePublicKey string `json:"resource_public_key"`
	// TargetURL is the private URL protected by this resource.
	TargetURL string `json:"target_url"`
	// Status is the resource lifecycle status returned by LayerV.
	Status string `json:"status,omitempty"`
	// Description is optional resource-level metadata.
	Description string `json:"description,omitempty"`
	// Tags are optional resource-level metadata.
	Tags []string `json:"tags,omitempty"`
	// CustomDomain is set when this resource is bound to a verified domain.
	CustomDomain *string `json:"custom_domain,omitempty"`
	// Alias is an optional owner-scoped handle for the resource.
	Alias *string `json:"alias,omitempty"`
	// Private reports the resource's privacy: true when only the owner and those
	// the owner allowed can create links for it, false when it is public. Nil
	// means the service did not say, which is not false: the SDK does not guess,
	// and nil must never be read as private. CreatePortalForURL and
	// ResourceByCRID return a handle that was not read from the service, so it
	// is nil there. See WithPrivate.
	Private *bool `json:"private,omitempty"`
	// AccessRequests reports whether people may ask the publisher for access to
	// this resource. Nil means the service did not say.
	AccessRequests *bool `json:"access_requests,omitempty"`
	// QURLCount is the reported token-row count, including rows awaiting TTL cleanup.
	// Nil means unknown: the service can omit a count when its read budget is exceeded.
	QURLCount *int `json:"qurl_count,omitempty"`
	// CreatedAt is the server creation time, when returned by the API.
	CreatedAt *time.Time `json:"created_at,omitempty"`
	// ExpiresAt is the server expiration time, when returned by the API.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// ResourceByCRID returns a resource handle bound to this client. Use it when you
// stored a LayerV CRID and want to mint more portals for it.
func (c *Client) ResourceByCRID(id string) *Resource {
	return &Resource{client: c, CRID: id}
}

// ResourceOption customizes ProtectURL and CreateResource.
type ResourceOption interface {
	applyResourceOption(*resourceOptions) error
}

type resourceOptionFunc func(*resourceOptions) error

func (f resourceOptionFunc) applyResourceOption(o *resourceOptions) error {
	return f(o)
}

type resourceOptions struct {
	consumerAccess *ConsumerAccessPolicy
	name           string
	description    string
	tags           []string
	customDomain   string
	alias          string
	private        *bool
}

// WithDescription attaches resource-level metadata.
func WithDescription(description string) ResourceOption {
	return resourceOptionFunc(func(o *resourceOptions) error {
		if strings.TrimSpace(description) == "" {
			return fmt.Errorf("%w: description must not be empty", ErrInvalidResourceRequest)
		}
		o.description = description
		return nil
	})
}

// WithTags attaches resource-level tags.
func WithTags(tags ...string) ResourceOption {
	return resourceOptionFunc(func(o *resourceOptions) error {
		if len(tags) == 0 {
			return fmt.Errorf("%w: at least one tag is required", ErrInvalidResourceRequest)
		}
		for i, tag := range tags {
			if strings.TrimSpace(tag) == "" {
				return fmt.Errorf("%w: tag %d must not be empty", ErrInvalidResourceRequest, i)
			}
		}
		o.tags = slices.Clone(tags)
		return nil
	})
}

// WithCustomDomain binds the resource to a custom domain already verified in
// LayerV.
func WithCustomDomain(domain string) ResourceOption {
	return resourceOptionFunc(func(o *resourceOptions) error {
		if strings.TrimSpace(domain) == "" {
			return fmt.Errorf("%w: custom domain must not be empty", ErrInvalidResourceRequest)
		}
		o.customDomain = domain
		return nil
	})
}

// WithAlias assigns an owner-scoped handle to the resource.
func WithAlias(alias string) ResourceOption {
	return resourceOptionFunc(func(o *resourceOptions) error {
		if strings.TrimSpace(alias) == "" {
			return fmt.Errorf("%w: alias must not be empty", ErrInvalidResourceRequest)
		}
		o.alias = alias
		return nil
	})
}

// ResourceCreateOption sets something a resource is given when it is created.
// It is accepted by every call that can create a resource: ProtectURL and
// CreateResource, CreatePortalForURL, and EnsureConnectorResourceWithOptions.
//
// It is also a PortalOption so that CreatePortalForURL can take it. CreatePortal
// mints a link for a resource that already exists and rejects it with
// ErrInvalidPortalRequest.
type ResourceCreateOption interface {
	ResourceOption
	PortalOption
	ConnectorResourceOption
}

// WithName sets the public name of the resource a call creates: the name
// recipients see on the qURL page, in link previews, and on the passkey they
// save. It is not WithDescription, which stays a private owner note. It is sent
// only when set and needs a LayerV service version that accepts it.
//
// LayerV requires it whenever the call creates a resource (a refusal matches
// ErrResourceNameRequired) and ignores it on reuse. The SDK refuses a blank,
// padded, multi-line, hidden-character, or over-100-character name before
// sending, and CreatePortal rejects it. When WithName is given twice, the last
// wins. See
// docs/issuing-links.md#resource-name.
func WithName(name string) ResourceCreateOption {
	return resourceNameOption(name)
}

type resourceNameOption string

// validateResourceName mirrors the service's ValidatePreviewName plus non-empty.
func validateResourceName(name string, errKind error) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("%w: name must not be empty", errKind)
	}
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) > 100 {
		return fmt.Errorf("%w: name must be valid UTF-8 of at most 100 characters", errKind)
	}
	if strings.TrimSpace(name) != name || strings.ContainsFunc(name, hiddenOrLineBreak) {
		return fmt.Errorf("%w: name must be one line without control characters or surrounding whitespace", errKind)
	}
	return nil
}

// hiddenOrLineBreak matches what the service refuses in a preview name.
func hiddenOrLineBreak(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

func (o resourceNameOption) applyResourceOption(cfg *resourceOptions) error {
	cfg.name = string(o)
	return validateResourceName(cfg.name, ErrInvalidResourceRequest)
}

func (o resourceNameOption) applyPortalOption(cfg *portalOptions) error {
	cfg.name = string(o)
	return validateResourceName(cfg.name, ErrInvalidPortalRequest)
}

func (o resourceNameOption) applyConnectorResourceOption(cfg *connectorResourceOptions) error {
	cfg.name = string(o)
	return validateResourceName(cfg.name, ErrInvalidResourceRequest)
}

// WithPrivate states the privacy of the resource a call creates: true for a
// private resource, which only its owner and those the owner allowed can create
// links for, and false for a public one.
//
// Leaving the option out sends nothing, and the service's default applies. That
// default is not the same on every service version: an older service treated
// "not stated" as public, and the service now creates a private resource. A
// caller that needs a private resource whichever version answers should state
// WithPrivate(true), and a caller that needs a public one must state
// WithPrivate(false).
//
// Privacy is chosen when a resource is created and does not change afterward.
// These calls return the caller's existing resource when there is one, with the
// privacy it already has; the service refuses a stated value that differs from
// it, and the refusal is an *APIError. Leave the option out to reuse a resource
// as it is, and read Resource.Private or ConnectorResource.Private to learn
// what it has. CreatePortalForURL does not report privacy back; use ProtectURL
// when the caller must read it.
//
// Stating both values in one call is rejected before any request is sent.
func WithPrivate(private bool) ResourceCreateOption {
	return resourcePrivacyOption(private)
}

type resourcePrivacyOption bool

// statePrivacy records a stated privacy and refuses a contradiction, so a
// composed option list cannot silently turn a private resource public.
func statePrivacy(current **bool, private bool, errKind error) error {
	if *current != nil && **current != private {
		return fmt.Errorf("%w: privacy is stated as both private and public", errKind)
	}
	*current = &private
	return nil
}

func (o resourcePrivacyOption) applyResourceOption(cfg *resourceOptions) error {
	return statePrivacy(&cfg.private, bool(o), ErrInvalidResourceRequest)
}

func (o resourcePrivacyOption) applyPortalOption(cfg *portalOptions) error {
	return statePrivacy(&cfg.private, bool(o), ErrInvalidPortalRequest)
}

func (o resourcePrivacyOption) applyConnectorResourceOption(cfg *connectorResourceOptions) error {
	return statePrivacy(&cfg.private, bool(o), ErrInvalidResourceRequest)
}

// ProtectURL creates or reuses a LayerV resource for targetURL. The SDK rejects
// malformed URLs and embedded credentials; LayerV validates and registers the
// target when the request reaches the platform.
//
// A new resource takes the service's default privacy unless WithPrivate states
// it; the returned Resource reports what the service says the resource has.
func (c *Client) ProtectURL(ctx context.Context, targetURL string, opts ...ResourceOption) (*Resource, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: nil client", ErrInvalidClientConfig)
	}
	if err := validateTargetURL(targetURL, ErrInvalidResourceRequest); err != nil {
		return nil, err
	}

	var cfg resourceOptions
	for _, opt := range opts {
		if opt == nil {
			return nil, fmt.Errorf("%w: nil ResourceOption", ErrInvalidResourceRequest)
		}
		if err := opt.applyResourceOption(&cfg); err != nil {
			return nil, err
		}
	}

	reqBody := createResourceRequest{
		TargetURL:      targetURL,
		Name:           cfg.name,
		Description:    cfg.description,
		Tags:           cfg.tags,
		CustomDomain:   cfg.customDomain,
		Alias:          cfg.alias,
		Private:        cfg.private,
		ConsumerAccess: cfg.consumerAccess,
	}

	var env struct {
		Data createResourceResponse `json:"data"`
		Meta struct {
			FoundExisting *bool `json:"found_existing"`
		} `json:"meta"`
	}
	if err := c.postJSON(ctx, "/v1/resources", reqBody, &env); err != nil {
		return nil, err
	}
	resource, err := env.Data.resource()
	if err != nil {
		return nil, err
	}
	if !consumerCreationPolicyConfirmed(resource.Private, resource.ConsumerAccess, cfg.consumerAccess, env.Meta.FoundExisting != nil && *env.Meta.FoundExisting) {
		return nil, fmt.Errorf("%w: private consumer policy was not confirmed", ErrInvalidAPIResponse)
	}
	resource.client = c
	return resource, nil
}

// CreateResource is the API-shaped alias for ProtectURL.
func (c *Client) CreateResource(ctx context.Context, targetURL string, opts ...ResourceOption) (*Resource, error) {
	return c.ProtectURL(ctx, targetURL, opts...)
}

// Portal is the qURL link returned by the LayerV qURL API.
type Portal struct {
	// CRID identifies the protected resource this link opens.
	CRID string
	// ResourcePublicKey is the returned verification key.
	ResourcePublicKey string
	// Link is the shareable qURL link.
	Link string
	// Site is the qURL-hosted site for this resource, when returned by the API.
	Site string
	// ExpiresAt is the link expiration time, when returned by the API.
	ExpiresAt *time.Time
	// ExpiresInSeconds is the server-granted issuance lifetime; nil means unknown.
	// Idempotent replays retain this value; ExpiresAt is the absolute expiry.
	ExpiresInSeconds *int
	// QURLID identifies the specific access token, when returned by the API.
	QURLID string
	// Label is the token label, when returned by the API.
	Label string
	// TargetPath is the recorded Connector path scope; nil means bare origin.
	TargetPath *string
}

// PortalOption customizes CreatePortal.
type PortalOption interface {
	applyPortalOption(*portalOptions) error
}

type portalOptionFunc func(*portalOptions) error

func (f portalOptionFunc) applyPortalOption(o *portalOptions) error {
	return f(o)
}

type portalOptions struct {
	notBefore       string
	expiresAt       string
	expiresIn       string
	label           string
	oneTimeUse      *bool
	maxSessions     *int
	sessionDuration string
	targetPath      string
	// private and name belong to the resource CreatePortalForURL may create,
	// not to the link. They are never part of a request for an existing resource.
	private *bool
	name    string
}

const maxTargetPathLength = 2048

// ValidFor sets how long the qURL link should be valid. The SDK requires at
// least one minute as a client-side guardrail; the LayerV API remains the
// source of truth for account limits. There is intentionally no SDK-side maximum
// because an account may allow longer-lived portals. If omitted, the API applies
// its default lifetime, which is governed server-side by the LayerV API and
// account settings rather than by the SDK. Values are serialized with hours as
// the largest unit so both portal duration fields — this one and
// WithSessionDuration's — use the same h/m/s grammar. (ShareResource's
// ttl_seconds is an integer wire field and does not use that grammar.)
func ValidFor(d time.Duration) PortalOption {
	return portalOptionFunc(func(o *portalOptions) error {
		expiresIn, err := formatAPIDuration(d, time.Minute)
		if err != nil {
			return err
		}
		o.expiresIn = expiresIn
		return nil
	})
}

// WithLabel attaches a human-readable label to the qURL link.
func WithLabel(label string) PortalOption {
	return portalOptionFunc(func(o *portalOptions) error {
		if strings.TrimSpace(label) == "" {
			return fmt.Errorf("%w: label must not be empty", ErrInvalidPortalRequest)
		}
		o.label = label
		return nil
	})
}

// WithAccessWindow sets when a hosted link for an existing resource can open
// and when access ends, including active sessions. Use whole-second times.
// The service can shorten the window to the resource's own expiry.
func WithAccessWindow(start, end time.Time) PortalOption {
	return portalOptionFunc(func(o *portalOptions) error {
		if start.IsZero() || !end.After(start) || start.Nanosecond() != 0 || end.Nanosecond() != 0 {
			return fmt.Errorf("%w: access window needs a start and a later end, both at whole seconds", ErrInvalidPortalRequest)
		}
		o.notBefore = start.UTC().Format(time.RFC3339)
		o.expiresAt = end.UTC().Format(time.RFC3339)
		return nil
	})
}

// OneTimeUse makes the qURL link expire after its first successful use.
func OneTimeUse() PortalOption {
	return portalOptionFunc(func(o *portalOptions) error {
		v := true
		o.oneTimeUse = &v
		return nil
	})
}

// Reusable sends an explicit one_time_use:false so the qURL link keeps working
// after its first use. qURL Connector links are single-use when one_time_use
// is omitted, unless max_sessions is greater than 1. Of OneTimeUse and
// Reusable, the last one given applies.
func Reusable() PortalOption {
	return portalOptionFunc(func(o *portalOptions) error {
		v := false
		o.oneTimeUse = &v
		return nil
	})
}

// MaxSessions limits concurrent sessions for this qURL link. Use 0 for
// unlimited sessions; the SDK sends an explicit max_sessions:0, while omitting
// this option leaves the server default in effect. The LayerV API remains the
// source of truth for account limits.
func MaxSessions(n int) PortalOption {
	return portalOptionFunc(func(o *portalOptions) error {
		if n < 0 {
			return fmt.Errorf("%w: max sessions must not be negative", ErrInvalidPortalRequest)
		}
		o.maxSessions = &n
		return nil
	})
}

// WithSessionDuration sets how long access lasts after someone opens the link.
// Durations must be at least one second and whole seconds. Omit this option to
// use the server default; zero is rejected rather than treated as default. The
// LayerV API remains the source of truth for account limits. Values are
// serialized with hours as the largest unit, so both portal duration fields —
// this one and ValidFor's — use the same h/m/s grammar.
func WithSessionDuration(d time.Duration) PortalOption {
	return portalOptionFunc(func(o *portalOptions) error {
		sessionDuration, err := formatAPIDuration(d, time.Second)
		if err != nil {
			return err
		}
		o.sessionDuration = sessionDuration
		return nil
	})
}

// WithTargetPath scopes a qURL for an existing tunnel resource to one path and
// its descendants. The SDK requires a canonical ASCII path with optional query;
// LayerV owns the tunnel-only resource gate. CreatePortalForURL
// rejects this option because that API does not address an existing resource.
func WithTargetPath(targetPath string) PortalOption {
	return portalOptionFunc(func(o *portalOptions) error {
		if !validPortalTargetPath(targetPath) {
			return fmt.Errorf("%w: target path must be a canonical ASCII path with optional query and at most %d bytes", ErrInvalidPortalRequest, maxTargetPathLength)
		}
		o.targetPath = targetPath
		return nil
	})
}

// CreatePortal asks LayerV to mint a qURL link for an existing resource. It
// rejects WithPrivate: privacy is chosen when a resource is created.
func (c *Client) CreatePortal(ctx context.Context, resource *Resource, opts ...PortalOption) (*Portal, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: nil client", ErrInvalidClientConfig)
	}
	if resource == nil {
		return nil, fmt.Errorf("%w: resource must not be nil", ErrInvalidPortalRequest)
	}
	if resource.client != nil && resource.client != c {
		return nil, fmt.Errorf("%w: resource is bound to a different client", ErrInvalidPortalRequest)
	}
	if err := crid.Validate(resource.CRID); err != nil {
		return nil, fmt.Errorf("%w: resource CRID must be valid: %w", ErrInvalidPortalRequest, err)
	}
	reqBody, err := buildCreatePortalRequest(opts)
	if err != nil {
		return nil, err
	}

	path := "/v1/resources/" + url.PathEscape(resource.CRID) + "/qurls"
	verify := ManagedIssuerVerifier(c.baseURL)
	reqBody.IncludeIssuerProof = verify != nil
	var env apiEnvelope[createPortalResponse]
	if err := c.postJSON(ctx, path, reqBody, &env); err != nil {
		return nil, err
	}
	if env.Data.CRID == "" {
		return nil, invalidAPIResponseOutcome("portal response is missing CRID", ErrNoCRID)
	}
	if env.Data.CRID != resource.CRID {
		return nil, invalidAPIResponseOutcome("portal response CRID differs from request", ErrCRIDMismatch)
	}
	return env.Data.portal(reqBody.TargetPath, verify)
}

// CreatePortal asks LayerV to mint a qURL link for this resource.
func (r *Resource) CreatePortal(ctx context.Context, opts ...PortalOption) (*Portal, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: resource must not be nil", ErrInvalidPortalRequest)
	}
	if r.client == nil {
		return nil, fmt.Errorf("%w: resource is not bound to a client", ErrInvalidPortalRequest)
	}
	return r.client.CreatePortal(ctx, r, opts...)
}

// CreatePortalForURL creates or reuses the resource for targetURL and returns a
// portal in one API call. The returned resource is bound to this client and can
// be stored or reused to mint more portals; only its ID and caller-supplied
// TargetURL are populated. Use ProtectURL when you need the full
// server-populated resource metadata.
//
// A resource this call creates takes the service's default privacy unless
// WithPrivate states it. The answer to this call does not report privacy, so
// the returned Resource leaves Private nil either way.
func (c *Client) CreatePortalForURL(ctx context.Context, targetURL string, opts ...PortalOption) (*Portal, *Resource, error) {
	if c == nil {
		return nil, nil, fmt.Errorf("%w: nil client", ErrInvalidClientConfig)
	}
	if err := validateTargetURL(targetURL, ErrInvalidPortalRequest); err != nil {
		return nil, nil, err
	}
	reqBody, err := buildCreatePortalForURLRequest(targetURL, opts)
	if err != nil {
		return nil, nil, err
	}

	verify := ManagedIssuerVerifier(c.baseURL)
	reqBody.IncludeIssuerProof = verify != nil
	var env apiEnvelope[createPortalResponse]
	if err := c.postJSON(ctx, "/v1/qurls", reqBody, &env); err != nil {
		return nil, nil, err
	}
	portal, err := env.Data.portal("", verify)
	if err != nil {
		return nil, nil, err
	}
	resource := &Resource{
		client:            c,
		CRID:              portal.CRID,
		ResourcePublicKey: portal.ResourcePublicKey,
		TargetURL:         targetURL,
	}
	return portal, resource, nil
}

// RevokePortal immediately revokes one minted qURL link. It is the single
// revoke entry point for every link this client mints, because the platform
// mints one kind of qURL however you ask for it:
//
//   - CreatePortal / CreatePortalForURL — pass Portal.CRID and
//     Portal.QURLID.
//   - ShareResource — pass the CRID you shared and ShareLink.QURLID.
//
// The resource locator must be a valid CRID. The credential needs qurl:write.
// The 204 response has no JSON body; other successful portal methods retain
// the SDK's fail-closed response decoding.
//
// Revocation is scoped to the one link the qurlID names — the resource and
// its other live links are untouched — and is not idempotent. The first call
// returns nil and the link stops working; revoking the same link again fails
// because the qURL is no longer active, with an error matching
// ErrPortalRevoked. A caller that only needs the link dead can treat
// errors.Is(err, ErrPortalRevoked) as settled; other API failures surface as
// *APIError exactly like the rest of the client.
func (c *Client) RevokePortal(ctx context.Context, resourceCRID, qurlID string) error {
	if c == nil {
		return fmt.Errorf("%w: nil client", ErrInvalidClientConfig)
	}
	if err := crid.Validate(resourceCRID); err != nil {
		return fmt.Errorf("%w: resource CRID must be valid: %w", ErrInvalidPortalRequest, err)
	}
	if err := validateResourceItemID(qurlID, ErrInvalidPortalRequest); err != nil {
		return err
	}
	path := "/v1/resources/" + url.PathEscape(resourceCRID) + "/qurls/" + url.PathEscape(qurlID)
	if err := c.deleteNoContent(ctx, path); err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusConflict && apiErr.Code == "revoked" {
			return fmt.Errorf("%w: %w", ErrPortalRevoked, err)
		}
		return err
	}
	return nil
}

// Keep opaque IDs server-authoritative while excluding credentials and path navigation.
func validateResourceItemID(id string, kind error) error {
	value := strings.TrimSpace(id)
	if value == "" || value == "." || value == ".." || strings.HasPrefix(value, "at_") {
		return fmt.Errorf("%w: item id must be nonempty, must not be an access token, and must not be a dot segment", kind)
	}
	return nil
}

type createResourceRequest struct {
	ConsumerAccess *ConsumerAccessPolicy `json:"consumer_access,omitempty"`
	TargetURL      string                `json:"target_url"`
	Name           string                `json:"name,omitempty"`
	Description    string                `json:"description,omitempty"`
	Tags           []string              `json:"tags,omitempty"`
	CustomDomain   string                `json:"custom_domain,omitempty"`
	Alias          string                `json:"alias,omitempty"`
	// Private is nil when the caller did not state privacy and is then left out
	// of the request, so the service default applies. It is a pointer because a
	// stated false must reach the service; a plain bool would drop it.
	Private *bool `json:"private,omitempty"`
}

type createResourceResponse struct {
	ConsumerAccess *ConsumerAccessPolicy `json:"consumer_access,omitempty"`
	ID             string                `json:"resource_id"`
	CRID           string                `json:"crid"`
	TargetURL      string                `json:"target_url"`
	Status         string                `json:"status"`
	Description    string                `json:"description"`
	Tags           []string              `json:"tags"`
	CustomDomain   *string               `json:"custom_domain"`
	Alias          *string               `json:"alias"`
	Private        *bool                 `json:"private"`
	AccessRequests *bool                 `json:"access_requests"`
	QURLCount      *int                  `json:"qurl_count"`
	CreatedAt      *time.Time            `json:"created_at"`
	ExpiresAt      *time.Time            `json:"expires_at"`
}

func (r createResourceResponse) resource() (*Resource, error) {
	if !isValidConnectorResourceID(r.ID) {
		return nil, invalidAPIResponseOutcome("missing or invalid resource public key", nil)
	}
	if !nativeConnectorCRIDMatches(r.CRID, r.ID) {
		return nil, invalidAPIResponseOutcome("missing or invalid key-bound CRID", nil)
	}
	return &Resource{
		ResourcePublicKey: r.ID,
		ConsumerAccess:    r.ConsumerAccess,
		CRID:              r.CRID,
		TargetURL:         r.TargetURL,
		Status:            r.Status,
		Description:       r.Description,
		Tags:              slices.Clone(r.Tags),
		CustomDomain:      r.CustomDomain,
		Alias:             r.Alias,
		Private:           r.Private,
		AccessRequests:    r.AccessRequests,
		QURLCount:         r.QURLCount,
		CreatedAt:         r.CreatedAt,
		ExpiresAt:         r.ExpiresAt,
	}, nil
}

type createPortalRequest struct {
	IncludeIssuerProof bool   `json:"include_issuer_proof,omitempty"`
	NotBefore          string `json:"not_before,omitempty"`
	ExpiresAt          string `json:"expires_at,omitempty"`
	ExpiresIn          string `json:"expires_in,omitempty"`
	Label              string `json:"label,omitempty"`
	OneTimeUse         *bool  `json:"one_time_use,omitempty"`
	MaxSessions        *int   `json:"max_sessions,omitempty"`
	SessionDuration    string `json:"session_duration,omitempty"`
	TargetPath         string `json:"target_path,omitempty"`
}

type createPortalForURLRequest struct {
	TargetURL string `json:"target_url"`
	createPortalRequest
	// Private follows createResourceRequest.Private: nil is left out, and a
	// stated false is sent.
	Private *bool  `json:"private,omitempty"`
	Name    string `json:"name,omitempty"`
}

type createPortalResponse struct {
	IssuerProof       []byte          `json:"issuer_proof_v1"`
	ResourcePublicKey string          `json:"resource_id"`
	CRID              string          `json:"crid"`
	QURLLink          string          `json:"qurl_link"`
	QURLSite          string          `json:"qurl_site"`
	ExpiresAt         *time.Time      `json:"expires_at"`
	ExpiresInSeconds  *int            `json:"expires_in_seconds"`
	QURLID            string          `json:"qurl_id"`
	Label             string          `json:"label"`
	TargetPath        json.RawMessage `json:"target_path"`
}

func (r createPortalResponse) portal(expectedTargetPath string, verify IssuerVerifier) (*Portal, error) {
	var recordedTargetPath *string
	if len(r.TargetPath) == 0 {
		if expectedTargetPath != "" {
			return nil, invalidAPIResponseOutcome("mint response omitted the requested target path", nil)
		}
	} else {
		var value string
		if json.Unmarshal(r.TargetPath, &value) != nil || !validPortalTargetPath(value) || value != expectedTargetPath {
			return nil, invalidAPIResponseOutcome("mint response target path differs from request", nil)
		}
		recordedTargetPath = &value
	}
	if !isValidConnectorResourceID(r.ResourcePublicKey) {
		return nil, invalidAPIResponseOutcome("missing or invalid resource public key", nil)
	}
	if !nativeConnectorCRIDMatches(r.CRID, r.ResourcePublicKey) {
		return nil, invalidAPIResponseOutcome("missing or invalid key-bound CRID", nil)
	}
	if strings.TrimSpace(r.QURLLink) == "" {
		return nil, invalidAPIResponseOutcome("missing qurl_link", nil)
	}
	if verify != nil {
		if err := verify(r.QURLLink, r.CRID, r.IssuerProof); err != nil {
			return nil, err
		}
	}
	return &Portal{
		ResourcePublicKey: r.ResourcePublicKey,
		CRID:              r.CRID,
		Link:              r.QURLLink,
		Site:              r.QURLSite,
		ExpiresAt:         r.ExpiresAt,
		ExpiresInSeconds:  r.ExpiresInSeconds,
		QURLID:            r.QURLID,
		Label:             r.Label,
		TargetPath:        recordedTargetPath,
	}, nil
}

type apiEnvelope[T any] struct {
	Data T `json:"data"`
}

// request returns the link fields of a mint request. Privacy is not one of
// them; each caller decides what a stated privacy means for its endpoint.
func (cfg portalOptions) request() createPortalRequest {
	return createPortalRequest{
		NotBefore:       cfg.notBefore,
		ExpiresAt:       cfg.expiresAt,
		ExpiresIn:       cfg.expiresIn,
		Label:           cfg.label,
		OneTimeUse:      cfg.oneTimeUse,
		MaxSessions:     cfg.maxSessions,
		SessionDuration: cfg.sessionDuration,
		TargetPath:      cfg.targetPath,
	}
}

func buildCreatePortalRequest(opts []PortalOption) (createPortalRequest, error) {
	cfg, err := applyPortalOptions(opts)
	if err != nil {
		return createPortalRequest{}, err
	}
	if cfg.private != nil {
		return createPortalRequest{}, fmt.Errorf("%w: privacy is chosen when a resource is created, and this resource already exists", ErrInvalidPortalRequest)
	}
	if cfg.name != "" {
		return createPortalRequest{}, fmt.Errorf("%w: name is set when a resource is created, and this resource already exists; rename it with UpdatePreview", ErrInvalidPortalRequest)
	}
	if cfg.expiresIn != "" && cfg.expiresAt != "" {
		return createPortalRequest{}, fmt.Errorf("%w: WithAccessWindow cannot be combined with ValidFor", ErrInvalidPortalRequest)
	}
	return cfg.request(), nil
}

func buildCreatePortalForURLRequest(targetURL string, opts []PortalOption) (createPortalForURLRequest, error) {
	cfg, err := applyPortalOptions(opts)
	if err != nil {
		return createPortalForURLRequest{}, err
	}
	if cfg.notBefore != "" {
		return createPortalForURLRequest{}, fmt.Errorf("%w: an access window requires an existing resource", ErrInvalidPortalRequest)
	}
	if cfg.targetPath != "" {
		return createPortalForURLRequest{}, fmt.Errorf("%w: target path requires an existing resource", ErrInvalidPortalRequest)
	}
	return createPortalForURLRequest{
		TargetURL:           targetURL,
		createPortalRequest: cfg.request(),
		Private:             cfg.private,
		Name:                cfg.name,
	}, nil
}

func applyPortalOptions(opts []PortalOption) (portalOptions, error) {
	var cfg portalOptions
	for _, opt := range opts {
		if opt == nil {
			return portalOptions{}, fmt.Errorf("%w: nil PortalOption", ErrInvalidPortalRequest)
		}
		if err := opt.applyPortalOption(&cfg); err != nil {
			return portalOptions{}, err
		}
	}
	return cfg, nil
}

func validateTargetURL(targetURL string, errKind error) error {
	// Protected targets may be private http:// services. Credential-bearing API
	// origins layer validateHTTPSOrLoopbackURL on top instead.
	// This client only rejects malformed URLs and embedded credentials; LayerV
	// performs the server-side resource checks when the target is registered.
	_, err := parseHTTPURL(targetURL, "target URL", errKind)
	return err
}

func validateHTTPSOrLoopbackURL(rawURL, label string, errKind error) error {
	u, err := parseHTTPURL(rawURL, label, errKind)
	if err != nil {
		return err
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return fmt.Errorf("%w: %s must use https unless it targets localhost", errKind, label)
	}
	// Callers append fixed endpoint paths to the original string. A query or
	// fragment would capture or hide that suffix instead of extending the path.
	if u.RawQuery != "" || u.ForceQuery {
		return fmt.Errorf("%w: %s must not include a query", errKind, label)
	}
	// url.Parse represents an explicit empty fragment ("https://host/#") with
	// Fragment == ""; inspect the raw input as well so that suffix-capture form
	// cannot become indistinguishable from a URL with no fragment delimiter.
	if u.Fragment != "" || strings.Contains(rawURL, "#") {
		return fmt.Errorf("%w: %s must not include a fragment", errKind, label)
	}
	return nil
}

func parseHTTPURL(rawURL, label string, errKind error) (*url.URL, error) {
	if strings.TrimSpace(rawURL) == "" {
		return nil, fmt.Errorf("%w: %s must not be empty", errKind, label)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", errKind, label, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%w: %s must use http or https", errKind, label)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("%w: %s must include a host", errKind, label)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: %s must not include userinfo", errKind, label)
	}
	return u, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// postJSON sends a JSON POST with the SDK's generic success contract: any 2xx
// status is accepted, and the body is decoded into out when it is non-nil.
// Every generic-surface endpoint is a POST; endpoints whose documented status
// or empty body is part of their contract use doRequest instead.
func (c *Client) postJSON(ctx context.Context, path string, body, out any) error {
	return doAuthorizedJSON(ctx, c.httpClient, c.baseURL, c.credentials.Authorize, http.MethodPost, path, body, out, c.maxResponseBodyBytes)
}

func (c *Client) doRequest(ctx context.Context, method, path string, body any, contract apiResponseContract) error {
	contract.maxResponseBodyBytes = c.maxResponseBodyBytes
	return doAuthorizedRequest(ctx, c.httpClient, c.baseURL, c.credentials.Authorize, method, path, body, contract)
}

// doJSONStatus requires one exact successful status and a non-empty JSON body.
// It is used when an endpoint's documented status is part of its contract.
func (c *Client) doJSONStatus(ctx context.Context, method, path string, body, out any, expectedStatus int) error {
	return c.doRequest(ctx, method, path, body, apiResponseContract{
		expectedStatus: expectedStatus,
		bodyMode:       apiResponseBodyJSON,
		out:            out,
	})
}

// deleteNoContent requires HTTP 204 and a byte-empty body.
// Whitespace is still protocol content and deliberately fails this contract.
func (c *Client) deleteNoContent(ctx context.Context, path string) error {
	return c.doRequest(ctx, http.MethodDelete, path, nil, apiResponseContract{
		expectedStatus: http.StatusNoContent,
		bodyMode:       apiResponseBodyEmpty,
	})
}

func validateCredentials(ctx context.Context, provider CredentialProvider, baseURL string) error {
	if provider == nil {
		return fmt.Errorf("%w: credential provider must not be nil", ErrInvalidClientConfig)
	}
	if err := validateContext(ctx, ErrInvalidClientConfig); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL, http.NoBody)
	if err != nil {
		return fmt.Errorf("qurl: build credential validation request: %w", err)
	}
	return provider.Authorize(ctx, req)
}

func validateClientCredentialProvider(provider CredentialProvider, baseURL string) error {
	switch p := provider.(type) {
	case CredentialProviderFunc:
		if p == nil {
			return fmt.Errorf("%w: nil credential provider", ErrInvalidClientConfig)
		}
	case bearerTokenCredential:
		if err := validateCredentials(context.Background(), p, baseURL); err != nil {
			return err
		}
	case *cachedCredentialProvider:
		if p == nil {
			return fmt.Errorf("%w: credential provider must not be nil", ErrInvalidClientConfig)
		}
		if p.ttl <= 0 {
			return fmt.Errorf("%w: credential cache ttl must be positive", ErrInvalidClientConfig)
		}
		return validateClientCredentialProvider(p.provider, baseURL)
	}
	return nil
}

type requestAuthorizer func(context.Context, *http.Request) error

// doAuthorizedJSON preserves the SDK's generic contract: when out is nil, any
// 2xx status and body are accepted and ignored. Endpoint-specific callers that
// require an exact JSON or no-content response use doAuthorizedRequest with an
// explicit apiResponseContract instead.
func doAuthorizedJSON(ctx context.Context, httpClient HTTPDoer, baseURL string, authorize requestAuthorizer, method, path string, body, out any, maxResponseBodyBytes int) error {
	bodyMode := apiResponseBodyIgnored
	if out != nil {
		bodyMode = apiResponseBodyJSON
	}
	return doAuthorizedRequest(ctx, httpClient, baseURL, authorize, method, path, body, apiResponseContract{
		bodyMode:             bodyMode,
		out:                  out,
		maxResponseBodyBytes: maxResponseBodyBytes,
	})
}

type apiResponseBodyMode uint8

const (
	apiResponseBodyIgnored apiResponseBodyMode = iota
	apiResponseBodyJSON
	apiResponseBodyEmpty
)

type apiResponseContract struct {
	maxResponseBodyBytes int
	expectedStatus       int
	bodyMode             apiResponseBodyMode
	out                  any
}

func doAuthorizedRequest(ctx context.Context, httpClient HTTPDoer, baseURL string, authorize requestAuthorizer, method, path string, body any, contract apiResponseContract) error {
	if httpClient == nil {
		return fmt.Errorf("%w: HTTP client must not be nil", ErrInvalidClientConfig)
	}
	if authorize == nil {
		return fmt.Errorf("%w: credential provider must not be nil", ErrInvalidClientConfig)
	}

	reqBody := io.Reader(http.NoBody)
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("qurl: encode API request: %w", err)
		}
		// Do not wipe raw when Do returns: net/http may return an early response
		// while its write goroutine is still consuming the request body.
		reqBody = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, baseURL+path, reqBody)
	if err != nil {
		return fmt.Errorf("qurl: build API request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", sdkUserAgent())
	if err := authorize(ctx, req); err != nil {
		return fmt.Errorf("qurl: authorize API request: %w", err)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return &apiRequestOutcomeUnknownError{err: fmt.Errorf("qurl: API request failed: %w", err)}
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	limit := contract.maxResponseBodyBytes
	if limit == 0 {
		limit = maxAPIResponseBodyBytes
		if path == accessRulesPath {
			// The service JSON-escapes libraries up to 256 KiB.
			limit = 2 << 20
		}
	}
	var respBody []byte
	if apiContentLengthExceedsLimit(resp, limit) {
		err = &inputExceedsCapError{what: "API response body", limit: limit}
	} else {
		defer drainResponseBody(resp.Body)
		respBody, err = readCappedBody(resp.Body, limit, "API response body")
	}
	if err != nil {
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return &APIError{
				StatusCode: resp.StatusCode,
				Detail:     fmt.Sprintf("read API response: %v", err),
				err:        err,
			}
		}
		return invalidAPIResponseOutcome("read API response after successful status", err)
	}
	defer wipeBytes(respBody)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return apiErrorFromResponse(resp.StatusCode, respBody)
	}
	if contract.expectedStatus != 0 && resp.StatusCode != contract.expectedStatus {
		return invalidAPIResponseOutcome(fmt.Sprintf("API returned HTTP %d, want %d", resp.StatusCode, contract.expectedStatus), nil)
	}

	switch contract.bodyMode {
	case apiResponseBodyIgnored:
		return nil
	case apiResponseBodyJSON:
		if len(bytes.TrimSpace(respBody)) == 0 {
			return invalidAPIResponseOutcome("empty API response body after successful status", nil)
		}
		// RFC 8259 JSON exchanged between systems must be UTF-8. encoding/json
		// deliberately replaces malformed UTF-8 with U+FFFD, which would hide the
		// producer's exact invalid bytes before endpoint validation can reject them.
		if !utf8.Valid(respBody) {
			return invalidAPIResponseOutcome("API response body is not valid UTF-8", nil)
		}
		if err := json.Unmarshal(respBody, contract.out); err != nil {
			return invalidAPIResponseOutcome("decode API response after successful status", &apiResponseDecodeError{cause: err})
		}
		return nil
	case apiResponseBodyEmpty:
		if len(respBody) != 0 {
			return invalidAPIResponseOutcome(fmt.Sprintf("HTTP %d response body must be empty", resp.StatusCode), nil)
		}
		return nil
	default:
		return invalidAPIResponseOutcome("unknown API response body contract", nil)
	}
}

// Decoder errors (notably time.ParseError) can repeat private response values.
// Keep the cause available to errors.As without printing its contents in logs.
type apiResponseDecodeError struct{ cause error }

func (e *apiResponseDecodeError) Error() string { return "response JSON does not match the API shape" }
func (e *apiResponseDecodeError) Unwrap() error { return e.cause }

func invalidAPIResponseOutcome(detail string, cause error) error {
	if cause != nil {
		return &apiRequestOutcomeUnknownError{err: fmt.Errorf("%w: %s: %w", ErrInvalidAPIResponse, detail, cause)}
	}
	return &apiRequestOutcomeUnknownError{err: fmt.Errorf("%w: %s", ErrInvalidAPIResponse, detail)}
}

// apiRequestOutcomeUnknownError marks failures after an HTTP request was handed
// to the transport, or after a 2xx response arrived but could not be consumed.
// Reads intentionally share this transport/post-2xx marker so the common JSON
// helper has one failure contract; they pass it through like any other request
// failure. Mutation callers may additionally interpret it as possible committed
// side-effect ambiguity and refuse to replay. The underlying error remains
// matchable.
type apiRequestOutcomeUnknownError struct {
	err error
}

func (e *apiRequestOutcomeUnknownError) Error() string { return e.err.Error() }
func (e *apiRequestOutcomeUnknownError) Unwrap() error { return e.err }
func (e *apiRequestOutcomeUnknownError) Is(target error) bool {
	return target == ErrAPIRequestOutcomeUnknown
}

// sdkUserAgent returns the cached SDK User-Agent header. The value is derived
// from build info, which is fixed for the process lifetime, so it is computed
// once rather than on every request.
var sdkUserAgent = sync.OnceValue(computeSDKUserAgent)

func computeSDKUserAgent() string {
	const name = "qurl-go-sdk"
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return name
	}
	if info.Main.Path == "github.com/layervai/qurl-go" && usableBuildVersion(info.Main.Version) {
		return name + "/" + info.Main.Version
	}
	for _, dep := range info.Deps {
		if dep.Path == "github.com/layervai/qurl-go" && usableBuildVersion(dep.Version) {
			return name + "/" + dep.Version
		}
	}
	return name
}

func usableBuildVersion(version string) bool {
	return version != "" && version != "(devel)"
}

// readCappedBody reads at most max bytes from r, returning an error if the source
// held more rather than silently truncating it. It reads one byte past max so an
// over-limit body is detectable; otherwise oversized input can fail later as a
// confusing decode, parse, or pin mismatch. what names the body in errors.
func readCappedBody(r io.Reader, limit int, what string) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		wipeBytes(raw)
		return nil, fmt.Errorf("read %s: %w", what, err)
	}
	if len(raw) > limit {
		wipeBytes(raw)
		return nil, &inputExceedsCapError{what: what, limit: limit}
	}
	return raw, nil
}

type inputExceedsCapError struct {
	what  string
	limit int
}

func (e *inputExceedsCapError) Error() string {
	return fmt.Sprintf("%s exceeds %d-byte cap", e.what, e.limit)
}

func drainResponseBody(body io.Reader) {
	// The drain cap is best-effort connection reuse, not a second body-size
	// limit. After an oversized body, unread bytes may still prevent reuse; the
	// precise failure is more important than keeping that one connection hot.
	_, _ = io.Copy(io.Discard, io.LimitReader(body, maxAPIResponseDrainBytes))
}

// APIError is returned when the LayerV API responds with a non-2xx status.
type APIError struct {
	StatusCode int
	Code       string
	Type       string
	Title      string
	Detail     string
	err        error
}

func (e *APIError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Detail != "" {
		return fmt.Sprintf("qurl: API error %d: %s", e.StatusCode, e.Detail)
	}
	if e.Title != "" {
		return fmt.Sprintf("qurl: API error %d: %s", e.StatusCode, e.Title)
	}
	return fmt.Sprintf("qurl: API error %d", e.StatusCode)
}

func (e *APIError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

// Is exposes status-level ambiguity without changing the concrete APIError type.
// Read callers may retry normally; mutation callers must reconcile first. It
// also matches ErrResourceNameRequired for the 400 "name_required" refusal.
func (e *APIError) Is(target error) bool {
	if e != nil && target == ErrResourceNameRequired {
		return e.StatusCode == http.StatusBadRequest && e.Code == "name_required"
	}
	return e != nil && target == ErrAPIRequestOutcomeUnknown &&
		(e.StatusCode < http.StatusBadRequest || e.StatusCode >= http.StatusInternalServerError)
}

func apiErrorFromResponse(status int, body []byte) error {
	var parsed struct {
		Error struct {
			Code    string `json:"code"`
			Type    string `json:"type"`
			Title   string `json:"title"`
			Detail  string `json:"detail"`
			Message string `json:"message"`
		} `json:"error"`
		Code    string `json:"code"`
		Type    string `json:"type"`
		Title   string `json:"title"`
		Detail  string `json:"detail"`
		Message string `json:"message"`
	}
	// Some upstream failures are plain text, HTML, or invalid JSON. Treat that
	// as an unstructured API error and fall back to a capped body snippet below.
	_ = json.Unmarshal(body, &parsed)
	// LayerV and intermediate infrastructure can return either JSON:API-style
	// {"error": {...}} bodies or flat problem fields; preserve both shapes.
	code := cmp.Or(parsed.Error.Code, parsed.Code)
	apiType := cmp.Or(parsed.Error.Type, parsed.Type)
	title := apiErrorTextField(cmp.Or(parsed.Error.Title, parsed.Title))
	detail := apiErrorTextField(cmp.Or(parsed.Error.Detail, parsed.Detail, parsed.Error.Message, parsed.Message))
	if code == "" && apiType == "" && title == "" && detail == "" {
		detail = apiErrorBodySnippet(body)
	}
	return &APIError{
		StatusCode: status,
		Code:       code,
		Type:       apiType,
		Title:      title,
		Detail:     detail,
	}
}

func apiErrorTextField(value string) string {
	// Keep APIError.Error single-line and bounded even when structured problem
	// fields contain newlines or large prose details.
	return apiErrorBodySnippet([]byte(value))
}

func apiErrorBodySnippet(body []byte) string {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return ""
	}
	snippet := strings.Join(strings.Fields(string(body)), " ")
	if len(snippet) <= maxAPIErrorSnippetBytes {
		return snippet
	}
	return truncateUTF8(snippet, maxAPIErrorSnippetBytes) + "..."
}

func truncateUTF8(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func formatAPIDuration(d time.Duration, minDuration time.Duration) (string, error) {
	if d < minDuration {
		return "", fmt.Errorf("%w: duration must be at least %s", ErrInvalidPortalRequest, minDuration)
	}
	if d%time.Second != 0 {
		return "", fmt.Errorf("%w: duration must be whole seconds", ErrInvalidPortalRequest)
	}
	switch {
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour), nil
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute), nil
	default:
		return fmt.Sprintf("%ds", d/time.Second), nil
	}
}

func validateContext(ctx context.Context, invalidConfig error) error {
	if ctx == nil {
		return fmt.Errorf("%w: context must not be nil", invalidConfig)
	}
	return ctx.Err()
}
