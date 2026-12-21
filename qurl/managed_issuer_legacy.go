//go:build !go1.27

package qurl

func managedVerifier(bool) IssuerVerifier { return nil }
