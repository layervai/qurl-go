# Changelog

All notable changes to the `qurl` module. The `awsstore` module versions
independently under `awsstore/vX.Y.Z` tags.

Pre-1.0 semantic versioning: breaking changes land in minor versions (v0.N.0)
and are marked **Breaking** with what to change.

## Unreleased

- `PortalOpener` sends one `HEAD` of its target with the new session right
  after each open and renewal. qURL refuses a session whose first request
  misses its 10-second arrival allowance, so a session left idle until the
  first `Do` was refused until the next renewal. A refused claim fails the
  open, so `Ready` now means the session works. Expect that `HEAD` at the
  target about once an hour; a backend that routes `HEAD` to `GET` sees it.

- Raise the root and `awsstore` Go security floor to 1.26.12 for
  GO-2026-7052 in `net/http/httputil`.

- Direct UDP visitors answer a server cookie challenge with one authenticated
  retry. The retry keeps the same visitor session and signed invitation.

- Raise the root and `awsstore` Go security floor to 1.26.11 for
  GO-2026-6859 in `net/http`.

- **Breaking:** `ConsumerAccessPolicy` gains `EmailDomain` and
  `AllowedEmails` for the new `email_domain` mode, so the struct is no longer
  comparable, and neither is `ConsumerAccessOption` or any struct holding
  one: `==` and map keys stop compiling, and comparing them inside an
  interface such as `ResourceOption` panics at run time. Use `Equal`, or
  `SameDefinition` to ignore `Version`. `Validate` checks a policy locally.
  A contract ID must now be 1-128 letters, digits, `_` or `-`, matching the
  service, which already refused anything else.

- `ConsumerAccessPolicy.ApprovalExpiresIn` (`approval_expires_in`, `1h` to
  `365d`, review and keys only) bounds each approval or key opt-in. `Validate`
  checks it, and comparisons accept the service's stored form (`1w` as `7d`).

- `Reusable` is a `PortalOption` that sends an explicit `one_time_use: false`;
  qURL Connector links are single-use when the field is omitted.

- `Client.AccessRules` and `Client.SaveAccessRules` read and replace the
  account's saved access rules at `/v1/me/access-rules` (`AccessRule`, with
  `AccessRuleLinkLimits` and a contract rule's `AccessRulePayment`). A save is
  conditional on the version read: a 409 matches `ErrAccessRulesConflict` and
  a 400 matches `ErrInvalidAccessRules`. Registered-device clients may call
  both, and `RegisteredAgentResourceHTTPDoer` allows `GET` and `PUT` on the
  route with no query. An empty `QuickShareRuleID` is omitted and keeps the
  saved quick-share rule; send `"once"` to reset it.
  Rule fields the SDK does not model are kept in `Unknown` (on the rule, its
  link limits and its payment) and saved back unchanged; check
  `AccessRule.HasUnknownFields` before editing or applying a rule.

- `ManagedResource.LinkDefaults` reports a resource's saved `link_defaults`,
  and `ResourceUpdate.LinkDefaults` replaces them (`ClearLinkDefaults` removes
  them). The service stores them for clients and never applies them.

- **Breaking: creating a resource needs a public name.** Once the service
  enforces it, LayerV refuses a call that creates a URL or Connector resource
  without one (400 `name_required`, nothing written). `name` is sent only when
  set and needs a service version that accepts it. Pass the new `qurl.WithName` to
  `ProtectURL`, `CreateResource`, `CreatePortalForURL`, and
  `EnsureConnectorResourceWithOptions`; it is the name recipients see on the
  qURL page, in link previews, and on their saved passkey. It is ignored when
  the call reuses an existing resource, and `CreatePortal` rejects it. Match
  the refusal with `errors.Is(err, qurl.ErrResourceNameRequired)`.
  `EnsureConnectorResource` sends no name, so it can no longer create a
  resource. `UpdatePreview` can no longer clear a name: an empty
  `PreviewPatch.Name` is refused the same way.

- `RegisteredAgentResourceHTTPDoer` now accepts the publisher payment routes
  a linked device may use: `POST /v1/payments/connect`, and `GET` and
  `DELETE /v1/payments/account`, exactly, with no query. The service independently
  authorizes each request.

- **The minimum Go version is now 1.26.10, up from 1.26.9.** This fixes
  GO-2026-6809 in `crypto/x509` certificate verification. Builders pinned to
  Go 1.26.0 through 1.26.9 with `GOTOOLCHAIN=local` must update. The `awsstore`
  module and workspace use the same floor.

- Private consumer email-link enrollment and `email_verify` use the existing
  advertised `email_access_supported` capability. The client refuses email
  enrollment or continuation before sending private data if support is absent
  or false. Malformed capability data refuses discovery for all consumer
  operations, including passkeys. Email claims keep the same
  consumer peer key and do not open a resource; admission still requires the
  existing issuer, CRID, and leaf-key checks.

- A call made as a device can read the device key only when it sends it. Four
  new calls take a `DeviceKeySource`, a function that returns the key, in
  place of the key: `OpenCRIDAsDeviceFromKeySource` and
  `RequestCRIDLinkAsDeviceFromKeySource`, which resolve their configuration,
  and `OpenCRIDAsDeviceFromKeySourceWith` and
  `RequestCRIDLinkAsDeviceFromKeySourceWith`, which take an explicit `Config`.
  Use them when reading the key costs something, for example when the key is
  sealed. They send the same requests as the calls that take the key, under
  the same rule: a random key first, the device key only after "not found".
  - The source is called at most once in one call, and only when the first
    request was answered "not found". A public resource is answered by the
    first request, so the source is never called for it. It is not called
    either when the first request gets another answer or no answer, or when
    the call is refused before it sends anything.
  - The SDK owns the key the source returns. It uses the key for the second
    request and overwrites it with zeros before the call returns. Return a
    slice that nothing else uses. This differs from the calls that take the
    key, where the key stays the caller's.
  - A source that gives no usable key ends the call with the new
    `*DeviceKeySourceError`, and the request under the device key is not sent.
    `Err` holds the source's error. It matches `ErrInvalidDeviceKey` when the
    source returned a key that is not 32 bytes or holds only zero bytes.
    `FirstAnswer` holds the "not found" answer to the first request. The SDK
    puts nothing into the error that matches `ErrCRIDLinkNotFound` (it matches
    only when the source's own error does), and its message never holds the
    text of the source's error.
  - The context of the call covers the source. The source runs on a goroutine
    of its own, and the call does not wait for it when the context ends. The
    error is then the one for a context that ended between the two requests.
    A key that the source returns later is overwritten with zeros.
  - A panic of the source is passed on: the call panics with the same value
    on the goroutine of the caller, where a `recover` of the caller catches
    it. It is dropped when the context has ended first.
  - A nil source is `ErrInvalidDeviceKey`, before anything is sent and before
    any configuration is resolved.
  - `OpenCRIDAsDevice`, `RequestCRIDLinkAsDevice` and their `With` forms are
    unchanged, and so are the four calls that take no device key. There is no
    wire change.
- A registered device can open a private resource by CRID, with four new
  calls: `OpenCRIDAsDevice` and `RequestCRIDLinkAsDevice`, which resolve their
  configuration as `OpenCRID` and `RequestCRIDLink` do, and
  `OpenCRIDAsDeviceWith` and `RequestCRIDLinkAsDeviceWith`, which take an
  explicit `Config`. Each is the call it is named after with one more
  argument, the device's 32-byte X25519 static private key, the key
  `KnockRegisteredAgent` takes. A private resource can be opened by CRID only
  by a registered device that the owner allowed, or by the owner's own
  device. Every other client still gets `ErrCRIDLinkNotFound`.
  - The first request never carries the device key. It is the request
    `RequestCRIDLinkWith` sends, under a random key, and it carries nothing
    derived from the device key. Only when it is answered
    "not found" does the SDK send one second request, under the device key,
    and that answer is the result. Every other outcome of the first request is
    returned as it is. The source address of a request can still connect it
    to the device.
  - The second request is a real request to the server and counts against its
    per-source request limit.
  - The relay cannot forge a link or a refusal on either request, cannot
    read them, and cannot cause the second request. On the request under the
    device key, a relay that holds the device's public key can recognise the
    request, can see from the reply size whether a link was issued, and can
    make the call fail with `ErrServerOverloaded`, `ErrCRIDLinkProtocol` or
    `ErrMalformedReply`. On a call made as a device, read those three as "no
    usable answer". `docs/opening-links.md` has the full statement.
  - One context covers both requests. When it has ended by the time the first
    request is answered "not found", the second request is not sent. The
    error then matches the context's error and does not match
    `ErrCRIDLinkNotFound`. A context error does not say whether the device
    key was sent.
  - The key stays owned by the caller. The SDK does not keep or wipe it, and
    never logs it or puts it in an error. A key that is not 32 bytes, or that
    holds only zero bytes, is the new `ErrInvalidDeviceKey`, before anything
    is sent and before any configuration is resolved. It does not match
    `ErrInvalidResourceRequest`.
  - `OpenCRID`, `OpenCRIDWith`, `RequestCRIDLink` and `RequestCRIDLinkWith`
    are unchanged. They take no device key and send exactly one request.
  - `qurltest.CRIDLinkServer` gains `PrivateFor`, which makes its resource
    private for one device key, and `CRIDLinkRequest` gains `AsDevice`. With
    them a test can drive the new calls in process.
  - Matching server support is required.
- `RegisteredAgentResourceHTTPDoer` now also permits
  `DELETE /v1/resources/{id}/access-requests/{device_id}`: an owner refuses a
  waiting access request by the device identifier its listing shows, as well as
  by the request's six-digit code. `{device_id}` has the form the
  `allowed-passkeys` route already requires, four groups of four lowercase
  base32 characters joined by hyphens. Approval still takes a code only, and a
  segment of any other shape is still refused before the request is
  authorized. Matching service support is required.

- `WithPrivate` states the privacy of a resource a call creates. It is accepted
  by every call that can create one: `ProtectURL` and `CreateResource`,
  `CreatePortalForURL`, and the new `EnsureConnectorResourceWithOptions`
  (`EnsureConnectorResource` with options; the existing call is unchanged).
  `WithPrivate(true)` sends `private: true` and `WithPrivate(false)` sends
  `private: false`. A call that does not use the option sends exactly what it
  sent before, and the service's default applies. **That default is not the
  same on every service version:** an older service treated "not stated" as
  public, and the service now creates a private resource. State
  `WithPrivate(true)` when the resource must be private whichever version
  answers, and `WithPrivate(false)` when it must be public.
  - Privacy is chosen at creation. The creating calls return an existing
    resource with the privacy it already has, and the service refuses a stated
    value that differs. `CreatePortal` mints a link for an existing resource
    and rejects the option with `ErrInvalidPortalRequest`. Stating both values
    in one call is rejected before any request.
  - `Resource` and `ConnectorResource` gain `Private` and `AccessRequests`
    (whether people may ask the publisher for access), both `*bool`. `nil`
    means the service did not say, which is not `false`; it is `nil` for a
    handle that was not read from the service (`CreatePortalForURL`,
    `ResourceByCRID`, and a Connector resource resolved over the native path).
    Marshaled resource JSON writes `private` and `access_requests` when
    reported, a reported `false` included, and omits them otherwise.
  - New option types `ResourceCreateOption` (what `WithPrivate` returns) and
    `ConnectorResourceOption`.

- `RegisteredAgentResourceHTTPDoer` now permits the five routes an owner uses
  to answer people who ask for access to a private resource:
  `GET /v1/access-requests`, `GET /v1/resources/{id}/access-requests`,
  `POST /v1/resources/{id}/access-requests/{code}/approve`,
  `DELETE /v1/resources/{id}/access-requests/{code}`, and
  `DELETE /v1/resources/{id}/allowed-passkeys/{device_id}`. Each is accepted
  with that one method and no query. `{code}` must be exactly six ASCII digits
  and `{device_id}` four groups of four lowercase base32 characters joined by
  hyphens; any other shape is refused before the request is authorized.
  Matching service support is required.

- `OpenCRID` opens a resource from its CRID alone, with no link and no LayerV
  credentials: it asks the server for a short-lived qURL link, checks the link,
  and opens it bound to the CRID. `RequestCRIDLink` does the first step only
  and returns a `CRIDLink`: the link plus the display metadata the server
  reports (`QURLID`, `ExpiresAt`, `ResourceCreatedAt`, `Publisher`), under the
  names and absence rules of the same fields on `ShareLink`.
  `OpenCRIDWith` and `RequestCRIDLinkWith` take an explicit `Config`.
  - An issued link is used only after it passes every client check: on the
    deployment's link origin with no path or query, `qv2t1` transport, issuer
    signature under the trust store, signed resource key deriving the
    requested CRID, and an echoed CRID, if any, equal to the requested one. A
    failed check is a `*CRIDLinkRejectedError` whose `Class` names it; it
    matches the new `ErrCRIDLinkRejected`. The link is never returned, logged,
    or quoted in an error.
  - Refusals are typed: `ErrCRIDLinkNotFound`, `ErrCRIDLinkUnavailable`,
    `ErrCRIDLinkRateLimited`, `ErrCRIDResourceOffline`, `ErrCRIDResourceClosed`,
    and `ErrInvalidCRIDLinkRequest`. Each is also a `*ServerDenyError` carrying
    its code, as is any other decimal code the server answers with. A code
    outside those six is a server error: it matches none of the six sentinels
    and says nothing about the client's version. A busy server is
    `ErrServerOverloaded`. A reply whose body is not one JSON object with
    unique member names, or that has no outcome code, a success code, or a
    code that is not a decimal number, is `ErrCRIDLinkProtocol`, which wraps
    `ErrMalformedReply`.
  - A CRID that fails the local gate, or whose version is not active, is
    refused before any request with `ErrInvalidResourceRequest`.
  - Publisher metadata is display-only and unverified, exactly as on
    `ShareLink`: it is covered by neither the link signature nor the CRID.
  - In this version the link request always goes through the deployment's
    HTTPS relay, under a key minted per request. The open that follows uses
    native UDP.
  - Deployment files gain one optional object, `crid_link`, with `relay_url`
    (HTTPS, and listed in `relay_allowlist`) and `link_origin` (a bare HTTPS
    origin); `Config` gains `CRIDLink`. The request is sealed to the
    deployment's one cell, so `cells` must name exactly one. A deployment that
    names a `crid_link` therefore lists `relay_allowlist` next to `cells`:
    there the allowlist gates this one request, and links still open over
    native UDP with no fallback to the relay. A configuration that cannot
    carry the request fails with the new `ErrCRIDLinkNotConfigured`, which
    wraps `ErrNotConfigured`. **The embedded production deployment does not
    name a `crid_link` yet**, so these calls return that error until
    `QURL_DEPLOYMENT` names a file that does. Deployment decoding is strict: an
    SDK release older than this one rejects a file that contains `crid_link`.
  - `CheckCRIDLinkConfig` reports whether a CRID link request can be sent at
    all with the resolved deployment. It needs no CRID, sends nothing, and
    does not ask an installed `Provider`. `CheckCRIDLinkConfigWith` checks an
    explicit `Config`. The error tells two cases apart: a configuration that
    names no CRID link endpoint matches `ErrCRIDLinkNotConfigured` only, and
    one that names an endpoint that cannot be used also matches the new
    `ErrCRIDLinkMisconfigured`, which wraps `ErrCRIDLinkNotConfigured`.
  - `CRIDLinkConfig.UserAgent` is left out of the request when it holds a
    control character (U+0000 to U+001F, or U+007F), U+2028 or U+2029
    anywhere in the value. The request is still made. Any other value longer
    than 256 bytes of UTF-8 is cut at a character boundary.
  - New package `qurl/qurltest`, for tests of code that asks for a link by
    CRID. `qurltest.NewCRIDLinkServer` answers the request in process, with no
    socket: a link the SDK's own checks accept, built from the public
    conformance vectors, or any refusal code a test chooses. It has no option
    that turns a check off. Its `Config` and `Deployment` trust the public
    vector issuer key and are for tests only.
  - The client rules are the public `qurl-crid-link-knock-v1-vectors`
    conformance artifact, run case by case through the exported calls.
  - `crid.CRID` gains `Active`, which reports whether a version is one
    resources carry today rather than a reserved registration.
    `relayknocktest` gains `OpenUnknownInitiatorMessage` for test doubles that
    answer a request sent under a per-request key.
  - Matching server support is required.

- `ShareLink` now carries publisher metadata: `ResourceCreatedAt` (when the
  resource behind the CRID was created; nil when the service does not report
  it) and `Publisher`, a new `Publisher` type with the owner's self-declared
  `Name` and a `Verified` flag. `Client.Publisher` reads the authenticated
  owner's profile and `Client.SetPublisherName` sets or, with an empty name,
  removes its name; a name the service refuses matches the new
  `ErrInvalidPublisherName`. `RegisteredAgentResourceHTTPDoer` permits `GET`
  and `PATCH /v1/me/publisher`. Every publisher is unverified today, and a
  service that omits the fields decodes to unverified. The metadata is asserted
  by the service and is not covered by `VerifyCRID` or link verification;
  treat `Name` as untrusted text when displaying it. Matching service support
  is required for the fields and routes to be present.

- **The minimum Go version is now 1.26.6, up from 1.25.13.** `golang.org/x/crypto`
  v0.57.0 and `golang.org/x/sys` v0.48.0 declare `go 1.26.0`, and Go 1.25 is
  out of support. 1.26.6 is the oldest 1.26 release free of the reachable
  standard-library vulnerabilities (GO-2026-6218, GO-2026-6090, GO-2026-5972,
  GO-2026-5026). Builders pinned to a 1.25 toolchain (`GOTOOLCHAIN=local`) must
  update. `awsstore` moves to the same floor.

- **The minimum Go version is now 1.26.9, up from 1.26.6.** Advisories published
  on 2026-10-08 are reachable from this SDK on 1.26.6 through 1.26.8
  (GO-2026-6603, GO-2026-6604, GO-2026-6605, GO-2026-6607, GO-2026-6608,
  GO-2026-6610, GO-2026-6611, GO-2026-6612, GO-2026-6613, GO-2026-6617), and
  1.26.9 is the first 1.26 release that fixes them. Builders pinned to
  1.26.0 through 1.26.8 (`GOTOOLCHAIN=local`) must update. `awsstore` moves to
  the same floor.

- Conformance vectors are pinned at `qurl-conformance` v0.17.1, up from v0.14.0.
  The native Connector CRID artifact is byte-identical to v0.17.0; v0.17.1
  restores the public credential-recovery vectors this SDK tests against.

- `RegisteredAgentResourceHTTPDoer` now permits owner-scoped resource qURL
  listing, individual qURL updates and revocation, and session listing and
  termination. Resource qURL lists support pagination; session lists remain
  unpaginated. Matching service-side device authorization is required.

- **Breaking:** An unset deployment now selects embedded production issuer,
  cell, and Hub trust instead of returning a missing-configuration error.
  Set `QURL_DEPLOYMENT` for sandbox or custom deployments. Override files replace
  the full deployment; include all required issuers, cells, and Hub settings.

- **Breaking:** A configured native cell catalog no longer falls back to HTTPS
  relay for unknown cells, even with a relay allowlist. Complete the catalog
  or use a separate relay-only opener with a nil catalog and an allowlist.
  Remove `relay_allowlist` from deployment files that also list `cells`,
  unless the file names a `crid_link` (above), whose relay it gates.
  NHP remains version 1.1.

- **Breaking:** `Resource.QURLCount` is now `*int`. Check for nil before
  dereferencing; nil means the service did not report a complete count.
  Marshaled resource JSON omits `qurl_count` when unknown instead of inventing
  zero. A known zero remains present. The count includes token rows awaiting
  TTL cleanup, not only active links.

## v0.14.0 — 2026-09-07

- **Breaking:** All resource locators use CRID. Replace `ResourceByID` with
  `ResourceByCRID`, `Resource.ID` with `Resource.CRID`, and public-key metadata
  fields on `Resource`, `Portal`, and `ConnectorResource` with
  `ResourcePublicKey`. Persisted resource JSON now uses `crid` and
  `resource_public_key`; old resource handles are not converted.
- **Breaking:** Native continuity uses `ExpectedCRID` / `expected_crid`.
  Results require `crid` and `resource_public_key`; old wire fields are rejected.
  Pass the exact returned CRID on later starts. Keys remain verification data.
- **Breaking:** Create and mint responses require canonical P-256 DER SPKI keys
  bound to their CRIDs. Share and handle-based mint responses must retain the
  requested CRID. Both report missing/substituted identities through `ErrNoCRID`
  or `ErrCRIDMismatch`, wrapped with `ErrInvalidAPIResponse`.
- Deploy matching CRID-producing service and NHP versions before upgrading
  running clients. Preserve pending mutation nonces; there is no fallback or
  automatic state conversion. Native vectors match released conformance v0.17.0.

- **Breaking:** `PortalOpener.Close` now cancels active protected requests and
  response-body reads and blocks later redirect legs. A caller-canceled first
  `Start` returns the opener to `new` without recording a platform failure.
  Caller deadlines have the same request-scoped behavior; SDK open timeouts
  remain platform failures and are matchable with `ErrPortalOpenTimeout`. `Do`
  wraps each returned response body to retain the shutdown fence. Treat it as
  an `io.ReadCloser`, close it on every path, and drain request handlers before
  `Close` when shutdown needs a strict outbound-request fence.

## v0.13.0 — 2026-09-06

- Added `PortalOpener` for long-running services that call one NHP-protected
  target. `Start` opens and proactively renews one native UDP admission;
  request handling uses only the cached authenticated handle and does not repeat
  qURL verification, deployment discovery, cell DNS, an NHP knock, or a retry
  wait. The HTTP client still owns the normal target connection and its DNS.
  `Do` pins the exact authenticated target and supports same-origin redirects or
  strict redirect rejection for signed requests. `Health` is secret-free, and
  `Close` cancels discovery and transport work, waits for Start and renewal to
  stop, and clears retained state. Applications must drain concurrent `Do`
  calls before `Close` when shutdown needs a strict outbound-request fence.
  Background renewal retries with capped backoff for the full remaining
  lifetime of the cached admission, then stops at expiry. Successful opens
  have a five-second minimum gap before another renewal can start.
- **Breaking:** portal opens now prove that the fragment's X25519 private key
  derives the issuer-signed visitor public key. They also compare the full
  signed cell key with the deployment catalog key after the compact fingerprint
  lookup. Both mismatches fail before DNS or transport I/O. Minters must derive
  the signed `qurl_user_public_key_b64` claim from the matching fragment private
  key.
- **Breaking:** `qurl.Config` now has private native-transport state. Use keyed
  `qurl.Config` literals; downstream unkeyed composite literals no longer
  compile.
- Portal retries use a private visitor capability instead of retaining or
  serializing the qURL fragment secret. The capability stays process-local and
  is cleared with the portal state.

## v0.12.0 — 2026-09-02

- **Breaking:** the CRID share operator is renamed, with no compatibility
  aliases. `ShareResource`, `ShareResourceOptions`, and `ShareLink` replace
  `ResolveResource`, `ResolveResourceOptions`, and `ResolvedAccess`, and the
  guide moved to [docs/share-and-crid.md](docs/share-and-crid.md). Rename the
  call and the two types; fields, options, errors, and `VerifyCRID` are
  unchanged. On the wire the SDK now sends `POST /v1/resources/{id}/share`;
  `/resolve` is gone from qurl-service in the same cutover, so pair this
  version with a service that serves the share route (sandbox first).
- `RegisteredAgentResourceHTTPDoer` allowlists `POST /v1/resources/{id}/share`
  and rejects the retired `/resolve` suffix.

## v0.11.0 — 2026-09-01

- **Breaking:** registered-agent session admission and durable operation
  recovery now use native UDP only. `WithAgentRuntimeSessionRelay` and
  `AgentRuntimeSessionOption` were removed. `KnockRegisteredAgent` and
  `RecoverNativeSessionOperation` accept `AgentRuntimeUDPOption` again. Update
  named function values and change any `[]AgentRuntimeSessionOption` wrapper to
  `[]AgentRuntimeUDPOption`, and remove imports of the deleted
  `relayknock/sessionrelay` package. HTTPS session admission has no replacement:
  callers must reach the authenticated assigned cell over UDP 443. Durable
  operation and NHP wire semantics are unchanged.

## v0.10.0 — 2026-09-01

- **Breaking:** `KnockRegisteredAgent` and `RecoverNativeSessionOperation` now
  accept `AgentRuntimeSessionOption`. Existing `AgentRuntimeUDPOption` values
  still satisfy that interface; update function values or wrappers that name
  the old exact signature. A `[]AgentRuntimeUDPOption` slice does not convert as
  a whole: allocate `[]AgentRuntimeSessionOption` and copy each option into it
  before using `...`.
- Added `WithAgentRuntimeSessionRelay` for registered-session `NHP_KNK` and the
  one possible cookie-bound `NHP_RKN` over one trusted HTTPS relay origin. The
  transport authenticates replies with the assigned cell key, refuses
  redirects, sends no HTTP cookies, bounds each HTTPS flight, and has no retry,
  UDP fallback, or cross-cell fallback. A cookie challenge can cause two
  flights; a caller context deadline supplies the aggregate bound. The relay
  option takes precedence over UDP resolver, dialer, and bound options on session calls.
  Durable `NativeSessionOperation` close/recovery uses this relay. Assignment,
  enrollment, registration, resource discovery, and lower-level exact-session
  `NHP_EXT` remain native UDP operations; without a durable operation or UDP
  reachability, that lower-level admission remains until its server lease ends.

## v0.9.0 — 2026-09-01

- **Breaking:** successful qURL v2 portal opens now require the authenticated
  NHP reply to carry the signed application-session bearer. Use
  `ResourceHandle.AuthorizeContentRequest` on each HTTPS content request; it
  sends the bearer only to the exact granted origin and replaces stale or
  duplicate bearer cookies. The qURL platform and NHP server must support this
  reply field before clients update to v0.9.0. Set
  `http.Client.CheckRedirect` to `ResourceHandle.CheckContentRedirect` so Go
  does not copy the cookie to subdomains; the helper preserves the standard
  10-request limit and now reports `ErrTooManyContentRedirects` at that limit.
  `ResourceHandle.String` and `GoString` return a redacted representation and
  no longer use Go's default struct formatting. Successful ACKs with an
  invalid or non-HTTPS resource URL, or a noncanonical bearer encoding, now
  fail at reply interpretation before a content handle is created.

## v0.8.0 — 2026-08-23

- **Breaking:** registered-agent native knocks now require a positive,
  caller-owned `NativeKnockOptions.RunAttempt` in addition to `RunID`.
  Successful admissions return a nonzero durable `SessionID` and an opaque
  `NativeSessionReceipt` that is bound to the issuing cell, server key,
  issuance time, run id, and attempt. Keep the complete receipt in memory;
  field-only JSON serialization intentionally omits its private route and
  cannot be used for retirement.
- **Breaking:** retire a registered-agent admission with
  `RetireRegisteredAgentSession` only after its resource traffic has stopped
  and drained. Retry the same receipt on ambiguous transport failures until the
  server returns the same durable close event in `closing` or `closed` state,
  then wipe the device private key. The former resource/run-id exit contract is
  removed because it could not identify one admission without affecting a
  replacement or sibling session.
- Registered-agent ACKs now enforce the exact session-receipt success/denial
  union from qurl-conformance v0.13.0. Receipt, resource, address, error, and
  canonical-number drift is rejected before authority is retained; portal and
  generic knock envelopes remain unchanged.

## v0.7.0 — 2026-08-20

- **Breaking:** full qURL links now use the share-safe `qv2t1` fragment
  transport, which chunks all encoded qv2 fields at deterministic
  240-character boundaries. `VerifyLink` and `EnterPortal` reject the
  pre-release `#qv2.<claims>.<secret>.<signature>` full-link transport. The
  canonical qv2 cryptographic fragment and its exact signed claims bytes are
  unchanged. `IsCredentialLink` is the public shape classifier for callers
  that must route credential links to the fail-closed opener instead of a plain
  HTTP fetch. The SDK pins and runs the schema-v2 qURL conformance transport
  vectors at its real decoder boundary.

## v0.6.0 — 2026-08-19

- Added `WithAgentRuntimeEnrollmentCredentialProvider` for callers that mint a
  one-shot enrollment token lazily from the durable agent id. The callback runs
  exactly once under the setup lock only for fresh enrollment or pending-
  activation recovery; the SDK saves the agent id before calling it, requires
  exact-token replay for recovery, never retains the raw token in state, and
  clears the callback from the returned binding's renewal configuration.
  Completed state, pending completion, renewal, and offline open never invoke
  it. Combining it with an eager enrollment credential, an OTP provider, or
  offline open fails with `ErrInvalidRegisterConfig`. An explicitly empty eager
  credential is now treated as configured too, so it fails the same
  contradiction checks instead of being silently treated as absent. (#186)
- **Breaking:** the deprecated `RegisterAgentRuntime` and
  `OpenRegisteredAgentRuntime` entry points are gone, along with the no-op
  `WithAgentRuntimeReassignmentAdoption` and the `AgentRuntimeOpenOption` set
  that existed only for the removed open call. `ConnectAgentRuntime` is the
  single call on every start: pass the credential with
  `WithAgentRuntimeEnrollmentCredential` where you used to pass it
  positionally, and drop the adoption option — following a relocation has been
  the default since v0.3.0. Two error classes shift with the migration: a warm
  open's config faults now classify as `ErrInvalidRegisterConfig` where the
  removed open call used `ErrInvalidClientConfig`, and an option-free call on
  an empty store fails with an error wrapping `ErrAgentStateNotFound` and
  `ErrInvalidRegisterConfig` saying nothing is registered, naming the real
  remedies: enroll out of band (an installer) and reuse its store, or pass
  `WithAgentRuntimeEnrollmentCredential` — with `WithAgentRuntimeOTPProvider`
  for the default account one-time-code enrollment. Once a provider or
  credential is supplied, the usual enrollment-attempt classification applies
  instead. (#184)
- **Breaking:** `WithAgentRuntimeOfflineOpen` now returns
  `AgentRuntimeRegistrationOption` and belongs to `ConnectAgentRuntime` alone.
  Combining it with `WithAgentRuntimeEnrollmentCredential` or
  `WithAgentRuntimeOTPProvider` is a contradiction — enrollment needs the
  network an offline open forbids — and fails with
  `ErrInvalidRegisterConfig`. (#184)
- **Breaking:** `WithAgentRuntimePinnedAssignment` now returns the new
  `AgentRuntimeRenewalOption`, accepted by both entry points that renew an
  assignment — `ConnectAgentRuntime`, `RefreshAgentRuntime` — and a binding
  either returns applies the same policy to its own lease renewals. (#184)
- **Breaking:** `NewStaticProvider` takes a third argument: the cell entries
  the provider serves (pass `nil` to keep the relay-only shape).
  `StaticProvider` now implements `CellProvider`, and the transport rule is
  explicit: a provider without cells serves every open over the HTTPS relay;
  cells plus an allowlist knock catalog cells natively and fall back to the
  relay for the rest; cells alone is native-UDP-only, refusing a link outside
  the catalog with the new `ErrCellNotInCatalog` instead of silently
  downgrading. `DiscoveryProvider` remains relay-only — its manifest format
  carries no cells. **Breaking** reclassification on the pre-existing
  cells-without-allowlist paths too: `EnterPortalWith` with a `Config` carrying
  cells and no allowlist, and a deployment file with cells and no
  `relay_allowlist`, now refuse an out-of-catalog link with
  `ErrCellNotInCatalog` where they previously reported `ErrNotConfigured` —
  update any `errors.Is(err, ErrNotConfigured)` match there. (#184)
- **Breaking:** `ResolveResourceOptions.TTLSeconds int` is now
  `TTL time.Duration`, and `ResolvedAccess.QURL` is renamed `Link`. Zero still
  requests the server default lifetime. The wire carries whole seconds; a
  nonzero TTL with a sub-second remainder is rejected, not rounded. (#184)
- Added `Client.RevokePortal`: revoke one minted link immediately, with the
  same `qurl:write` credential that minted it. It is the single revoke entry
  point for every link the client mints — pass `Portal.ResourceID` and
  `Portal.QURLID` from a create, or the resource id you resolved and
  `ResolvedAccess.QURLID` from a `ResolveResource`. Only the named link dies;
  the resource and its other live links keep working. Revocation is
  deliberately not idempotent — a repeat revoke fails with the new
  `ErrPortalRevoked` sentinel while keeping the underlying `*APIError`
  matchable. (#184)
- Added `ResolvedAccess.QURLID`, the revocation handle for a resolve-minted
  link. Capture it alongside `Link`: neither is retrievable after the resolve
  response. It reads the `qurl_id` field the resolve endpoint now returns, so
  it is empty against a server predating that field — the one case where a
  resolve-minted link still has no individual revocation handle, and deleting
  the resource remains the lever. (#185)
- The Hub trust root is now resolved lazily, exactly where a Hub exchange
  becomes necessary. Opening completed state — warm or offline — no longer
  demands a trust root it would not use; enrollment and expired-lease renewal
  still require one, from `WithAgentRuntimeHub` or the deployment named by
  `QURL_DEPLOYMENT`, and fail with `ErrNoDeploymentHub` when neither is
  available. A fresh enrollment checks the trust root before persisting its
  minted identity, so a hub-less misconfiguration leaves the state store
  untouched. Only the no-hub class defers this way: a `QURL_DEPLOYMENT` file
  that cannot be read or parsed now fails every start at config time with
  `ErrInvalidRegisterConfig`, where a warm start previously succeeded silently
  and returned a binding that could never renew its own lease. (#184)
- `FileCredentials` — and with it `QURL_API_KEY_FILE`, explicit issuer-state
  paths, and `~/.config/qurl/token` — now accepts a file holding the raw
  bearer token, the form the Connector installer writes, alongside the
  existing JSON object with `"bearer_token"` or `"authorization"`. Empty or
  undecodable files now name the accepted formats instead of a bare decode
  error, every malformed credential-file shape — undecodable JSON included —
  now wraps `ErrInvalidClientConfig`, and a UTF-8 byte order mark ahead of a
  JSON envelope no longer misreads the file as a raw token. (#184)
- Tests are hermetic on contributor macOS machines: workflow-contract tests
  that need the GNU `timeout` binary skip with an install hint when it is not
  on PATH, and fixture repositories no longer read the contributor's global or
  system git config. (#184)
- Test renames follow the entry point: `TestRegisterAgentRuntime_*` and the
  runtime-open tests are now `TestConnectAgentRuntime_*`. (#184)
- CI maintenance: restored the credential-free review origin after the pinned
  review action runs, so the workflow's post-review trust guard remains
  meaningful instead of failing on the action's authenticated URL. (#187)

## v0.5.3 — 2026-08-14

- Raised the minimum Go version from 1.25.12 to 1.25.13. This is a security
  patch-floor update: Go 1.25.13 fixes four newly reported standard-library
  vulnerabilities reachable from the root module, including path-resolution,
  TLS post-handshake, ASN.1 recursion, and HTTP hostname-validation issues.
  Builders pinned to 1.25.12 must update their toolchain before upgrading. The
  root module, `awsstore`, and the development workspace remain aligned, and
  CI runs `govulncheck` at exactly the declared floor. (#175)
- Added the public `crid` package for Cryptographic Resource IDs. It provides
  strict `Parse` and `Validate` gates, a cheap `MatchesShape` dispatch check,
  typed rejection sentinels, version and environment reporting, and
  constant-time `KeyMatches` verification. The implementation is pinned to
  the released `qurl-crid-v1-vectors` conformance contract and fails closed
  when a delivered resource key does not match the CRID a caller already
  holds. (#174)
- `Resource` and `ConnectorResource` now carry the server-provided CRID when
  one exists. The field is optional, so older servers and keyless resources
  remain compatible. (#174)
- Added `Client.ResolveResource`, which exchanges either permanent identifier
  form for a fresh temporary access link, and `ResolvedAccess.VerifyCRID`,
  which binds that response to a caller-held resource key before use. A dark
  environment reports the new `ErrTemporaryAccessLinksDisabled` sentinel while
  preserving the underlying `*APIError` for inspection. (#174)
- qurl-conformance pinned at v0.12.5, up from v0.12.3, adopting the released
  `qurl-crid-v1-vectors` contract the new `crid` package is pinned to. (#174)
- Dependency and CI maintenance.

## v0.5.2 — 2026-08-10

- **The minimum Go version is now 1.25.12, down from 1.26.5.** This widens
  support to the whole Go 1.25 line, which matters most if you build on pinned
  or air-gapped CI (`GOTOOLCHAIN=local`) that cannot fetch a 1.26 toolchain.
  The floor remains a *security* floor rather than a preference for the newest
  release: 1.25.12 is the earliest version without the two standard-library
  vulnerabilities this SDK's code paths reach — GO-2026-5856 in `crypto/tls`
  and GO-2026-4970 in `os`, both fixed in 1.25.12 and 1.26.5 — and CI runs
  `govulncheck` at exactly the declared floor. Nothing that built against
  v0.5.1 stops building; this only removes a requirement that was stricter
  than anything in the module graph needed. (#162)
- `ErrInsecureAgentStatePermissions` now names the exact path and the exact
  command. Pointing a store at a path inside a directory that already exists at
  `0755` — a working directory, `$HOME`, anything `mkdir` made under the usual
  umask — failed with `state directory mode is 755, want 700` and left the
  operator to work out both which directory and what to run. It now ends
  `run: chmod 700 <dir>`, and the file-mode and writable-ancestor variants carry
  their own remedies; the ancestor case names the offending ancestor, which no
  `chmod` on the state directory could have fixed. Behavior is unchanged: the
  SDK still fails closed and still creates a missing state directory `0700`
  itself, rather than tightening a directory the caller already uses. (#159)
- An OTP enrollment that runs out its assignment ticket no longer blames the
  caller's callback. The assigned-cell OTP dispatch carries no acknowledgement,
  so "your provider was too slow" and "LayerV never sent the code" are the same
  observation at the client; the error now names both and says to check the
  credential's mailbox before debugging the callback. (#159)
- Corrected the headless enrollment guide, which listed the retired durable
  `agent` kind among the kinds `WithAgentRuntimeHeadlessEnrollment` accepts. It
  accepts `connector_bootstrap` and `bootstrap` only; a legacy `qurl:agent`
  key needs `WithAgentRuntimeAllowedRegistrationKeyKinds`. The option is also
  now documented as replacing the OTP provider and nothing else — every other
  option, `WithAgentRuntimeMetadata` included, stays. (#159)
- README overhaul: architecture diagram and glossary, credential setup via the
  [LayerV dashboard](https://layerv.ai/qurl/dashboard/keys), network
  requirements (outbound-only, NHP over UDP 443), and module/versioning notes.
  The changelog moved from the README to this file. (#150)
- qurl-conformance pinned at v0.12.3, up from v0.12.2. v0.12.3 relaxes its
  own Go directive to 1.25.12, which the floor change above required —
  conformance is test-only, but its directive folds into the root's. (#162)
- Dependency bumps and CI fixes for the JIT proof runner.

## v0.5.1 — 2026-08-05

- One-shot enrollment now names the remedy when the enrollment token was
  already consumed, instead of surfacing a bare deny. (#145)

## v0.5.0 — 2026-08-04

- **Breaking:** retired durable agent-kind enrollment; the default acceptance
  policy is account-only. Enrollments that relied on the durable agent kind
  must re-enroll under an account credential. (#139)
- Native knock denies are now classified and surfaced as `*ServerDenyError`
  instead of being rejected as malformed replies. (#140)
- qurl-conformance pinned at v0.12.2. (#141)

## v0.4.0 — 2026-08-04

- qurl-conformance pinned at v0.12.1, adopting the released conformance
  boundary for the 1.1 wire protocol. (#137)

## v0.3.0 — 2026-08-03

- **Breaking, and it requires action: you must upgrade to keep connecting.**
  The NHP wire protocol moves to 1.1, which authenticates the packet header
  inside the AEAD. 1.0 and 1.1 do not interoperate in either direction and
  there is no compatibility mode, so once LayerV's servers move to 1.1, an
  agent built against v0.2.0 or earlier fails every request with an explicit
  version error. Rebuild against this release and redeploy. Nothing about your
  code changes — no API moved — but a binary that is not rebuilt will not
  reconnect on its own.

  This closes a real defect rather than tidying the wire: under 1.0 the
  header's flag word was covered only by an unkeyed digest, so anyone who knew
  an agent's static public key and sat on the network path could alter how a
  reply was decoded and hand the caller bytes the server never sent.
  Authenticating the header is the fix, and it cannot be done compatibly.
  (#130)
- **Breaking:** enrollment now defaults to the emailed one-time code, for any
  runtime that can read a mailbox rather than humans specifically. A runtime
  with no address in reach opts out with the new
  `WithAgentRuntimeHeadlessEnrollment`; callers that previously enrolled with a
  pre-issued credential and no options must add it. Policy and provider must
  now agree in both directions: accepting the OTP kind without
  `WithAgentRuntimeOTPProvider` fails with `ErrAgentOTPRequired` before any
  network I/O, and installing a provider while excluding that kind is rejected
  as contradictory with `ErrInvalidRegisterConfig`.
- **Breaking:** `OpenRegisteredAgentRuntime` now takes the closed
  `AgentRuntimeOpenOption` set instead of `ClientOption`, matching the other
  lifecycle entry points. `WithAgentClientBaseURL` and
  `WithAgentClientHTTPClient` are unchanged there; generic `WithBaseURL`,
  `WithHTTPClient`, and `WithIssuerStatePath` are now rejected at compile time
  rather than at run time. The resource-only `OpenRegisteredAgent` still takes
  `ClientOption`.
- Added `ConnectAgentRuntime`, the single call a service makes on every start.
  It enrolls when nothing is registered yet (supply the credential with
  `WithAgentRuntimeEnrollmentCredential`), resumes an interrupted enrollment,
  and otherwise returns the existing registration. `RegisterAgentRuntime` and
  `OpenRegisteredAgentRuntime` are deprecated in its favor and unchanged.
- Added the native UDP connection lifecycle for services and agents:
  enrollment, emailed one-time codes, direct connections, strict conformance,
  and crash-safe activation/completion.
- Leases and relocation are now handled for you. Warm open renews an expired
  lease, a held binding renews itself as expiry approaches, re-running the
  connect call is safe on every start, and an authority-directed move is
  followed rather than surfaced. Placement is still only ever taken from an
  authenticated Hub result whose assignment generation advances.
  `WithAgentRuntimeReassignmentAdoption` is now a no-op and deprecated; opt out
  with `WithAgentRuntimeOfflineOpen` or `WithAgentRuntimePinnedAssignment`.
- `AgentRuntimeBinding`'s exported assignment fields are now written once, at
  construction, and never mutated by a renewal. They are safe to read from any
  goroutine; `binding.Assignment()` reports live placement.
- An interrupted registration now finishes at the placement its candidate is
  bound to before placement is reconciled, so a resume recovers a registration
  that was already recorded instead of losing it.
- Registration retries are budgeted per step, so a single call can span
  several of them before giving up. Use an outer context deadline when a
  smaller aggregate wall-clock ceiling is required.

## v0.2.0 — 2026-07-19

- Bounded native registration recovery to 90 days after the first
  authenticated assignment-ticket expiry, with a per-datagram deadline fence,
  immutable replacement anchor, and fail-closed pre-v6 pending-state
  migration.

## v0.1.1 — 2026-07-18

- Destroy the runtime result when setup unlock fails, so no key material
  outlives a failed open. (#88)

## v0.1.0 — 2026-07-17

- Initial tagged release.
- Removed the superseded public HTTP agent assignment/registration lifecycle.
  Everyday resource calls still use HTTPS, and browser behavior is unchanged.
- Added sealed full-`AgentState` storage and AWS-backed `AgentState` stores
  (the `awsstore` module).
