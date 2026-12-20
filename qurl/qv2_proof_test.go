//go:build go1.27

package qurl

import (
	"crypto/mldsa"
	"errors"
	"testing"
)

func TestIssuerProof(t *testing.T) {
	signer := newTestSigner(t)
	store := signer.trustStore(t)
	mint := func() string {
		claims, sig := signer.signClaims(t, baselineClaims(t))
		body, err := buildFragment(claims, mintSecretB64(t), sig)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := encodeTransportFragment(body)
		if err != nil {
			t.Fatal(err)
		}
		return "https://qurl.link/#" + encoded
	}
	link := mint()
	f, err := VerifyLink(link, store)
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	msg, err := f.issuerProofMessage()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := key.Sign(nil, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	check := func(ts *TrustStore, l string, valid bool) {
		t.Helper()
		got, err := VerifyLink(l, ts)
		if valid && (got == nil || err != nil) || !valid && (got != nil || !errors.Is(err, ErrSignature)) {
			t.Fatalf("expected valid=%t, got error %v", valid, err)
		}
	}
	pin := func(ts *TrustStore, k *mldsa.PublicKey) *TrustStore {
		t.Helper()
		strict, err := ts.WithIssuerProof(k, proof)
		if err != nil {
			t.Fatal(err)
		}
		return strict
	}
	strict := pin(store, key.PublicKey())
	check(strict, link, true)
	other := mint()
	check(store, other, true)
	check(strict, other, false)
	check(pin(newTestSigner(t).trustStore(t), key.PublicKey()), link, false)
	wrong, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	check(pin(store, wrong.PublicKey()), link, false)
	for _, bad := range [][]byte{nil, proof[:len(proof)-1], append(proof, 0)} {
		if _, err := store.WithIssuerProof(key.PublicKey(), bad); !errors.Is(err, ErrSignature) {
			t.Fatal("accepted malformed proof")
		}
	}
	if _, err := strict.WithIssuerProof(key.PublicKey(), proof); !errors.Is(err, ErrSignature) {
		t.Fatal("replaced pinned proof")
	}
	proof[0] ^= 1
	check(strict, link, true)
	check(pin(store, key.PublicKey()), link, false)
}

func TestIssuerProofProductionPin(t *testing.T) {
	t.Setenv(EnvDeploymentPath, "invalid-override")
	if _, err := ProductionTrustStoreWithProof(nil); !errors.Is(err, ErrSignature) {
		t.Fatal("missing detached proof must fail")
	}
	if _, err := ProductionTrustStoreWithProof(make([]byte, mldsa.MLDSA65().SignatureSize())); err != nil {
		t.Fatal(err)
	}
}
