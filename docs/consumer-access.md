# Private consumer access

Use `WithConsumerAccess(ConsumerAccessPolicy{Mode: "invite_only", Version: 1})`
when creating a resource with `ProtectURL` or qURL Connector. Modes are `keys`,
`invite_only`, `email_capture`, `email_domain`, `review` and `contract`. Public resources continue
to use their existing flow. Change an existing private policy with
`UpdateConsumerAccess`, the current version, and the next policy version.

For email-based modes, recipients verify their mailbox first. They can continue
with email access or opt in to save a passkey. Set `RequirePasskey: true` in the
resource policy to require passkey setup after verification:

```go
policy := qurl.ConsumerAccessPolicy{
    Mode: "email_domain", Version: 1, EmailDomain: "example.com",
    RequirePasskey: true,
}
```

Use the same field with `UpdateConsumerAccess` and the next version to change an
existing policy. Updates replace the policy: keep `RequirePasskey: true` when
changing other settings if the application must still require it. The API
enforces it for email capture, domain, invitation and review modes. Review still needs publisher approval. Changing the policy can end
access under its previous version. A compatible service is required; an older
service rejects the new field. Saved `AccessRule` snapshots keep the setting,
including an explicit false value. If you put `require_passkey` in an access
rule's `Unknown` map before upgrading, move it to `RequirePasskey`; writing a
modeled field through `Unknown` is refused.

Publisher methods are `InviteConsumer`, `ListConsumerInvitations`,
`ResendConsumerInvitation`, `RevokeConsumerInvitation`, `ListConsumerGrants`,
`ApproveConsumerGrant`, `DenyConsumerGrant` and `RevokeConsumerGrant`. Lists return
`NextCursor`. Decisions require the version read from the grant or invitation.
Without a Stripe payment policy, contract approval requires a trusted publisher
backend entitlement receipt and expiry; the SDK does not verify payment.
Contract grant replies omit consumer
email and global credentials.

For paid contracts, call `ConnectPublisherStripe`, open the returned consent URL,
then read `PublisherStripeAccount`. Set `ConsumerAccessPolicy.Payment` to a
`CRIDPaymentPolicy` with that `AccountID` and an active fixed `PriceID` from the
connected account. Use `WithConsumerAccess` for a new resource or
`UpdateConsumerAccess` for an existing CRID. The service makes paid access private
and verifies payment; manual approval is unavailable. LayerV collects 3%, including
renewals. A one-time price accepts `AccessSeconds`; zero lasts for the resource
lifetime. A recurring price requires zero and grants only the paid invoice period.

Consumers use `NewConsumerEnrollmentClient` with an independently obtained CRID,
a locally held Noise peer key, and trusted deployment configuration. `Info`
checks support before `Exchange` sends a mailbox code, invitation token or proof.
Use `ConsumerProofChallenge` for a passkey challenge. Email modes require a
verified mailbox and explicit consent to disclose it to the publisher. Mailbox
proof does not prove a person's legal identity.

`MintAdmission` takes the enrollment reference and a consumer-generated leaf
private key. It verifies the signed resource against the held CRID and verifies
the leaf key before it returns `ConsumerAdmission`. Reuse `Open` on that object
for session renewal. JSON and formatted output omit its keys and capability.
Keep peer keys, leaf keys and enrollment references in protected local state;
do not copy them to assistant notes or publisher API requests.

A removal reply can report `session_cleanup: pending`. Access is revoked, but
active connection cleanup is not yet confirmed. Retry the same removal and
version until `complete`. Do not report active connections stopped from a
`pending` receipt. Features remain disabled by default during integration.

When consumer access is enabled, the hosted preview card offers
**Email me an access link** as a backup to passkeys, except for Stripe paid
contracts, which require a passkey. Publishers cannot disable the backup for
other policies. The recipient verifies the mailbox and consents to disclose it to
the publisher, including in keys and contract modes. Contract grant replies still omit email.
Invitations, approval,
entitlement, expiry, and revocation still apply.

Mailbox control authorizes an email-backed grant. It does not recover or reuse
a passkey-backed grant; first use must pass the invitation, approval, or
entitlement checks for that mode. Revoke each grant separately. Later
email logins reuse that mailbox's email-backed resource grant. Publishers must
account for mailbox access as a supported way to obtain access.

To allow verified mailboxes from one exact domain, use `ConsumerAccessPolicy{Mode: "email_domain", Version: 1, EmailDomain: "layerv.ai"}`. The domain must be lowercase and must not include a wildcard, URL, or trailing dot. Mailboxes on subdomains do not match. The SDK checks the domain again when it confirms resource creation or a policy update.

For invite-only resources, set `AllowDelegation: new(false)` to prevent the
recipient from inviting another user. An explicit value requires confirmation
from the service. Omit it to accept the service default. Use
`DefaultDeploymentConfig()` to load trusted settings before calling
`NewConsumerEnrollmentClient`. Treat a deployment override as trusted input.
