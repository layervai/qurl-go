//go:build go1.27

package qurl

import (
	"crypto/mldsa"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/pem"
	"fmt"
)

//go:embed issuer-proof-production.pem
var productionProofPEM []byte

// ProductionTrustStoreWithProof pins the public LayerV production issuer keys
// shipped with this SDK. It ignores deployment overrides and makes no network
// requests. Pass the base64-decoded issuer_proof_v1 from the individual link
// response. Use the result with VerifyLinkForCRID or EnterPortalWith.
func ProductionTrustStoreWithProof(proof []byte) (*TrustStore, error) {
	d, err := parseDeployment(shippedDeploymentJSON, "(shipped)")
	if err != nil {
		return nil, err
	}
	cfg, err := d.config()
	if err != nil {
		return nil, err
	}
	return withPinnedProof(cfg.TrustStore, productionProofPEM, proof)
}

func withPinnedProof(ts *TrustStore, pin, proof []byte) (*TrustStore, error) {
	block, rest := pem.Decode(pin)
	if block == nil || block.Type != "PUBLIC KEY" || len(rest) != 0 {
		return nil, fmt.Errorf("%w: invalid issuer proof pin", ErrSignature)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := parsed.(*mldsa.PublicKey)
	if err != nil || !ok {
		return nil, fmt.Errorf("%w: invalid issuer proof key", ErrSignature)
	}
	return ts.WithIssuerProof(key, proof)
}

//go:embed issuer-proof-sandbox.pem
var sandboxProofPEM []byte

func sandboxTrustStoreWithProof(proof []byte) (*TrustStore, error) {
	der, err := base64.StdEncoding.DecodeString("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAENFdduoxTKKqu1ofCbYljF9Y+dbjYZvz424EzoO0xfmIK4sHCi8HbM7+nBb9BTXxHRFdh3dXIcSuaWBRmXxtnmw==")
	if err != nil {
		return nil, err
	}
	ts, err := NewTrustStoreFromDER(map[string][]byte{"qurl-issuer-sandbox-2026-07": der})
	if err != nil {
		return nil, err
	}
	return withPinnedProof(ts, sandboxProofPEM, proof)
}

func managedVerifier(sandbox bool) IssuerVerifier {
	pin := ProductionTrustStoreWithProof
	if sandbox {
		pin = sandboxTrustStoreWithProof
	}
	return func(link, expectedCRID string, proof []byte) error {
		ts, err := pin(proof)
		if err == nil {
			_, err = VerifyLinkForCRID(link, expectedCRID, ts)
		}
		if err != nil {
			// Never echo untrusted fields from a share link in errors.
			return invalidAPIResponseOutcome("issuer proof verification failed", ErrSignature)
		}
		return nil
	}
}
