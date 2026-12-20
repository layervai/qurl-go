//go:build go1.27

package qurl

import (
	"crypto/mldsa"
	"crypto/x509"
	_ "embed"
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
	block, rest := pem.Decode(productionProofPEM)
	if block == nil || block.Type != "PUBLIC KEY" || len(rest) != 0 {
		return nil, fmt.Errorf("%w: invalid production proof pin", ErrSignature)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := parsed.(*mldsa.PublicKey)
	if err != nil || !ok {
		return nil, fmt.Errorf("%w: invalid production proof key", ErrSignature)
	}
	return cfg.TrustStore.WithIssuerProof(key, proof)
}
