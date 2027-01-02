package qurl

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Shipped deployment knowledge.
//
// Opening a link needs two static facts about LayerV: which issuer keys to trust,
// and where the cells listen. Neither is secret, neither is in the link, and
// neither changes often — so the SDK ships them, exactly as it already ships a
// default credential path for issuing. Without this every integrator writes the
// same ~100 lines of key decoding and endpoint wiring before their first open,
// which is the friction this file exists to delete.
//
// Precedence, most specific first:
//
//  1. a Provider installed with SetDefaultProvider  — full programmatic control
//  2. QURL_DEPLOYMENT=/path/to/deployment.json      — self-hosted and sandbox
//  3. the deployment shipped in this build          — the common case, zero config
//
// A build that ships no issuers still fails closed: EnterPortal returns
// ErrNotConfigured rather than opening a link it cannot verify.

// EnvDeploymentPath names a deployment JSON file that overrides the shipped one.
const EnvDeploymentPath = "QURL_DEPLOYMENT"

//go:embed deployment.json
var shippedDeploymentJSON []byte

// DeploymentCell is one cell's published identity: where it listens for native
// NHP UDP, and the public key that identifies it. The key is how a link is
// matched to a cell — links carry the same key in their signed claims — so a
// deployment file can only say where a cell IS, never change which key an opener
// will accept.
type DeploymentCell struct {
	CellID             string `json:"cell_id"`
	Host               string `json:"host"`
	Port               int    `json:"port"`
	ServerPublicKeyB64 string `json:"server_public_key_b64"`
}

// Deployment is the static, non-secret description of a qURL deployment.
type Deployment struct {
	// Issuers are the trusted issuer keys (kid -> P-256 SPKI DER, base64).
	Issuers []ManifestIssuer `json:"issuers"`
	// Cells are the native UDP endpoints openers may knock directly.
	Cells []DeploymentCell `json:"cells"`
	// RelayAllowlist gates relay-only operation when Cells is absent. It also
	// gates CRIDLink.RelayURL, and a deployment that names a CRIDLink lists it
	// next to Cells: with Cells present it gates that one request and nothing
	// else.
	RelayAllowlist []string `json:"relay_allowlist"`
	// Hub is the single pinned Hub trust root an agent registers against. It is
	// the same class of fact as Cells -- where a LayerV-operated endpoint lives
	// and which key identifies it -- so it belongs in the same shipped file
	// rather than being retyped by every integrator. Optional: a deployment that
	// only opens links needs no hub, and an explicit WithAgentRuntimeHub still
	// wins over whatever is shipped here.
	Hub *HubBootstrap `json:"hub,omitempty"`
	// CRIDLink is where a client that holds only a CRID asks for a link.
	// Optional: a deployment without it opens links exactly as before, and a
	// CRID link request against it fails with ErrCRIDLinkNotConfigured. Its
	// values are carried into the opener Config unchecked and validated when a
	// request is made, so a wrong relay URL or link origin fails that request
	// and cannot stop a link from opening.
	//
	// Deployment decoding is strict, here as everywhere in the file. An object
	// with an unknown or misspelled member, or a member of the wrong type, is a
	// malformed deployment file, and a malformed file opens nothing. For the
	// same reason a file that sets "crid_link" is rejected by an SDK release
	// that predates this field: add it only to files read by releases that
	// know it.
	CRIDLink *DeploymentCRIDLink `json:"crid_link,omitempty"`
}

// deploymentHub returns the resolved deployment's Hub trust root, if it has
// one (the QURL_DEPLOYMENT file when set, the shipped deployment otherwise).
//
// Registration used to demand that every caller hand-assemble HubBootstrap from
// a host, a port, and a base64 X25519 key it had to source out of band. That is
// the same "install the trust configuration yourself" step that made opening a
// link a hundred-line exercise, and it has the same fix: the SDK already knows
// the deployment it was built to talk to.
func deploymentHub() (*HubBootstrap, error) {
	d, err := resolveDeployment()
	if err != nil {
		return nil, err
	}
	if d == nil || d.Hub == nil {
		return nil, ErrNoDeploymentHub
	}
	hub := *d.Hub
	return &hub, nil
}

// ErrNoDeploymentHub reports that neither an explicit caller-supplied Hub trust
// root nor a deployment hub was available.
var ErrNoDeploymentHub = fmt.Errorf(
	"%w: no Hub trust root is configured (set %s to a deployment file with a \"hub\"; ConnectAgentRuntime also accepts WithAgentRuntimeHub, and RefreshAgentRuntime takes a HubBootstrap argument)",
	ErrNotConfigured, EnvDeploymentPath,
)

// ErrNoDeployment reports that the selected deployment has no issuer keys,
// including an empty override or a custom build with no embedded issuer keys.
var ErrNoDeployment = fmt.Errorf("%w: selected deployment has no issuer keys (configure issuers in %s or the embedded deployment)", ErrNotConfigured, EnvDeploymentPath)

// LoadDeployment reads and validates a deployment JSON file.
func LoadDeployment(path string) (*Deployment, error) {
	// #nosec G304 G703 -- reading an operator-chosen path is this function's entire
	// purpose: QURL_DEPLOYMENT names the deployment file. The contents are
	// non-secret public trust config and are fully validated below; a caller who
	// can set this path can already set anything else about the process.
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("qurl: read deployment %s: %w", path, err)
	}
	return parseDeployment(raw, path)
}

func parseDeployment(raw []byte, source string) (*Deployment, error) {
	var d Deployment
	// Reuse the manifest path's strict decoder rather than a looser local one:
	// both files describe trust, so both should reject an unknown field (a typo
	// or stale key silently ignored) and trailing data (a second concatenated
	// value silently dropped) identically.
	if err := strictDecodeJSON(raw, &d); err != nil {
		return nil, fmt.Errorf("qurl: parse deployment %s: %w", source, err)
	}
	return &d, nil
}

// config turns a Deployment into opener Config. Issuers are required; cells and
// the relay allowlist are each optional, but at least one must be present or no
// transport could ever carry an open.
func (d *Deployment) config() (Config, error) {
	if d == nil || len(d.Issuers) == 0 {
		return Config{}, ErrNoDeployment
	}
	// Reuse the manifest path's issuer decoding rather than re-implementing it, so
	// a deployment file and a discovery manifest agree byte-for-byte on what a
	// valid issuer key is.
	trust, allow, err := buildTrustMaterial(&Manifest{
		Issuers:        d.Issuers,
		RelayAllowlist: d.RelayAllowlist,
	})
	if err != nil {
		return Config{}, err
	}

	cfg := Config{TrustStore: trust}
	// A list of only blank entries is not an allowlist — NewRelayAllowlist drops
	// blanks, so it would yield one that rejects every host while still looking
	// configured. Reject it here rather than letting every open die later at
	// ValidateRelayURL with a far less obvious diagnostic.
	relays := 0
	for _, entry := range d.RelayAllowlist {
		if strings.TrimSpace(entry) != "" {
			relays++
		}
	}
	if len(d.RelayAllowlist) > 0 && relays == 0 {
		return Config{}, fmt.Errorf("%w: relay_allowlist has only blank entries", ErrNotConfigured)
	}
	if relays > 0 {
		cfg.RelayAllowlist = allow
	}
	if len(d.Cells) > 0 {
		entries := make([]CellEntry, 0, len(d.Cells))
		for _, cell := range d.Cells {
			entries = append(entries, CellEntry{
				ServerPublicKeyB64: cell.ServerPublicKeyB64,
				CellID:             cell.CellID,
				Host:               cell.Host,
				Port:               cell.Port,
			})
		}
		catalog, err := NewCellCatalog(entries)
		if err != nil {
			return Config{}, err
		}
		cfg.Cells = catalog
	}
	if cfg.Cells == nil && cfg.RelayAllowlist == nil {
		return Config{}, fmt.Errorf("%w: deployment has neither cells nor a relay allowlist", ErrNotConfigured)
	}
	// Copied through, not validated: resolveCRIDLinkEndpoint checks the values
	// against this same Config on every CRID link request. Checking them here as
	// well would let a wrong value in an optional object fail every link open in
	// the process. (The object's shape is another matter: the strict decoder has
	// already refused a file whose crid_link has an unknown member.)
	if d.CRIDLink != nil {
		cfg.CRIDLink = &CRIDLinkConfig{
			RelayURL:   d.CRIDLink.RelayURL,
			LinkOrigin: d.CRIDLink.LinkOrigin,
		}
	}
	return cfg, nil
}

// resolveDeployment applies the deployment precedence exactly once: an explicit
// QURL_DEPLOYMENT file if set, otherwise whatever this build shipped. Both the
// opener config and the agent hub read through it so the two can never disagree
// about which deployment description is in effect.
func resolveDeployment() (*Deployment, error) {
	if path := strings.TrimSpace(os.Getenv(EnvDeploymentPath)); path != "" {
		return LoadDeployment(path)
	}
	return parseDeployment(shippedDeploymentJSON, "(shipped)")
}

// defaultDeploymentConfig resolves opener config from the environment override
// or the shipped deployment, in that order.
func defaultDeploymentConfig() (Config, error) {
	d, err := resolveDeployment()
	if err != nil {
		return Config{}, err
	}
	cfg, err := d.config()
	if errors.Is(err, ErrNoDeployment) {
		// Keep the actionable message: this build simply ships no trust yet.
		return Config{}, ErrNoDeployment
	}
	return cfg, err
}

// DefaultDeploymentConfig returns a fresh opener configuration for use with
// NewConsumerEnrollmentClient. It uses QURL_DEPLOYMENT when set, otherwise
// the embedded deployment. Only use a deployment file from a trusted source.
// The constructor validates the enrollment endpoint before any exchange.
func DefaultDeploymentConfig() (Config, error) {
	return defaultDeploymentConfig()
}
