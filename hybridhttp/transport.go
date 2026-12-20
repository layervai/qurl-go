// Package hybridhttp enforces hybrid TLS before sending requests to managed
// LayerV services. Customer origins retain their own transport policy.
package hybridhttp

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Transport routes requests to the shared managed transport or a caller's
// fallback. Its zero value uses http.DefaultTransport for other hosts.
type Transport struct{ Fallback http.RoundTripper }

func managed(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	// Each managed resource uses one DNS label under the site domain.
	if label, zone, ok := strings.Cut(host, "."); ok && label != "" && (zone == "qurl.site" || zone == "qurl.site.layerv.xyz") {
		return true
	}
	switch host {
	case "relay.layerv.ai", "relay.qurl.link.layerv.xyz",
		"api.layerv.ai", "api.layerv.xyz", "preview.layerv.ai", "preview.layerv.xyz",
		"devapi.layerv.ai", "devapi.layerv.xyz", "getqurllink.layerv.ai", "getqurllink.layerv.xyz",
		"qurl.site", "qurl.link", "mcp.connector.layerv.ai", "mcp.connector.layerv.xyz":
		return true
	}
	return false
}

func strict() *http.Transport {
	// An explicit transport keeps custom TLS dialers from bypassing the policy.
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}},
		TLSHandshakeTimeout:   10 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          100,
		ExpectContinueTimeout: time.Second,
	}
}

var shared = sync.OnceValue(strict)

// RoundTrip applies the TLS policy for each request destination.
func (t Transport) RoundTrip(r *http.Request) (*http.Response, error) {
	if managed(r.URL.Hostname()) {
		if r.URL.Scheme != "https" {
			return nil, errors.New("managed endpoint requires HTTPS")
		}
		return shared().RoundTrip(r)
	}
	if t.Fallback != nil {
		return t.Fallback.RoundTrip(r)
	}
	return http.DefaultTransport.RoundTrip(r)
}
