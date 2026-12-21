package qurl

import (
	"net/url"
	"strings"
)

// IssuerVerifier checks both issuer signatures and the expected resource
// identity for an individual link. The proof is the decoded issuer_proof_v1.
type IssuerVerifier func(link, expectedCRID string, proof []byte) error

// ManagedIssuerVerifier selects trusted public keys by the configured API
// origin, never by the response. On Go 1.27+ the SDK calls it automatically
// for managed create and share operations. Custom deployments and Go 1.26
// return nil and retain the prior request format.
func ManagedIssuerVerifier(baseURL string) IssuerVerifier {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "https" {
		return nil
	}
	switch strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")) {
	case "api.layerv.ai":
		return managedVerifier(false)
	case "api.layerv.xyz":
		return managedVerifier(true)
	}
	return nil
}
