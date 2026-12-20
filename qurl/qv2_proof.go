//go:build go1.27

package qurl

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
)

// WithIssuerProof returns a link-specific store that requires both the v2
// issuer signature and the detached ML-DSA-65 proof from admission state.
// Pin the proof key independently for the deployment. Never take a key from
// the link or retry with the original store after a verification error.
// The original store remains unchanged. Requires Go 1.27 or later.
func (ts *TrustStore) WithIssuerProof(key *mldsa.PublicKey, proof []byte) (*TrustStore, error) {
	if ts == nil || len(ts.keys) == 0 || ts.checkProof != nil || key == nil || key.Parameters() != mldsa.MLDSA65() || len(proof) != mldsa.MLDSA65().SignatureSize() {
		return nil, fmt.Errorf("%w: invalid issuer proof configuration", ErrSignature)
	}
	signature := bytes.Clone(proof)
	return &TrustStore{keys: ts.keys, checkProof: func(f *Fragment) error {
		message, err := f.issuerProofMessage()
		if err != nil {
			return err
		}
		if err := mldsa.Verify(key, message, signature, nil); err != nil {
			return fmt.Errorf("%w: invalid ML-DSA issuer proof", ErrSignature)
		}
		return nil
	}}, nil
}

// Match qurl-service/internal/issuerproof.Binding.message. The server signs
// the prefix followed by the digest. Claims and signature retain wire encoding.
func (f *Fragment) issuerProofMessage() ([]byte, error) {
	hash, err := publicKeyHashFromB64(f.Claims.QurlUserPublicKeyB64)
	if err != nil {
		return nil, err
	}
	h := sha512.New()
	for _, field := range []string{f.ClaimsB64, f.SigB64, f.Claims.ResourcePublicKeyB64, hash} {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(field))))
		h.Write([]byte(field))
	}
	if f.Claims.Iat <= 0 {
		return nil, fmt.Errorf("%w: invalid issuer proof time", ErrSignature)
	}
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(f.Claims.Iat)))
	return h.Sum([]byte("layerv/qurl-v2/issuer-resource-proof/v1\x00")), nil
}
