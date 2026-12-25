package qurl

import (
	"context"
	"net"
	"net/netip"

	"github.com/layervai/qurl-go/relayknock/nativeudp"
)

// AuthorizeNativePath sends a fresh authenticated knock from a local IPv4
// address to the issuing cell. It never sends the address in the body and
// never replaces, retires or journals an admission.
func AuthorizeNativePath(ctx context.Context, binding *AgentRuntimeBinding, key []byte, op NativeSessionOperation, receipt NativeSessionReceipt, host string, source netip.Addr, options ...AgentRuntimeUDPOption) error {
	if !source.Is4() || !source.IsGlobalUnicast() {
		return ErrInvalidNativeKnockInput
	}
	dialer := &net.Dialer{LocalAddr: &net.UDPAddr{IP: source.AsSlice()}}
	return authorizeNativePath(ctx, binding, key, op, receipt, host, dialer, options...)
}

func authorizeNativePath(ctx context.Context, binding *AgentRuntimeBinding, key []byte, op NativeSessionOperation, receipt NativeSessionReceipt, host string, dialer nativeudp.Dialer, options ...AgentRuntimeUDPOption) error {
	if host == "" || receipt.CellID != op.CellID || receipt.RunID != op.RunID || receipt.RunAttempt != op.RunAttempt {
		return ErrInvalidNativeKnockInput
	}
	cfg, endpoint, err := registeredAgentRetirementEndpoint(binding, key, receipt, options)
	if err != nil {
		return err
	}
	if err = validateNativeSessionOperationBinding(op, binding); err != nil {
		return err
	}
	if cfg.clock().UnixMilli() >= op.ExpiresAtMillis || cfg.dialer != nil {
		return ErrInvalidNativeSessionOperation
	}
	opts := NativeKnockOptions{RunID: op.RunID, RunAttempt: op.RunAttempt, ProtectedResourceID: op.ProtectedResourceID, Operation: &op, addPath: true}
	body, err := marshalNativeKnockApplicationBody(binding.AgentID, op.ResourceID, opts)
	if err != nil {
		return err
	}
	defer wipeBytes(body)
	udp := cfg.udpOptions(key)
	udp.Dialer = dialer
	retry, err := marshalNativeSessionApplicationBody(binding.AgentID, op.ResourceID, opts, nhpRKNHeaderType)
	if err != nil {
		return err
	}
	defer wipeBytes(retry)
	reply, err := nativeudp.KnockWithReknock(ctx, endpoint, body, retry, udp)
	if err != nil {
		return normalizeRelayError(err, ErrMalformedReply)
	}
	result, err := consumeNativeAgentKnockReply(reply, op.ResourceID, nativeAgentKnockExpectation{CellID: op.CellID, RunID: op.RunID, RunAttempt: op.RunAttempt, OperationID: op.OperationID, BindingSHA256: op.BindingSHA256})
	if err != nil {
		return err
	}
	if result.ResourceHost != host || result.SessionID != receipt.SessionID || result.SessionReceipt.SessionIssuedAtMillis != receipt.SessionIssuedAtMillis {
		return ErrMalformedReply
	}
	return nil
}
