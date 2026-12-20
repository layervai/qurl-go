package hybridhttp

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestBoundary(t *testing.T) {
	if !managed("API.LayerV.AI.") || managed("api.layerv.ai.example.org") || managed("customer.example") {
		t.Fatal("wrong host classification")
	}
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://api.layerv.ai", nil)
	if resp, err := (Transport{}).RoundTrip(r); err == nil {
		resp.Body.Close()
		t.Fatal("cleartext allowed")
	}
}

func TestNegotiation(t *testing.T) {
	for _, g := range []tls.CurveID{tls.X25519, tls.X25519MLKEM768} {
		var received atomic.Bool
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { received.Store(true) }))
		s.TLS = &tls.Config{CurvePreferences: []tls.CurveID{g}}
		s.StartTLS()
		tr := strict()
		tr.TLSClientConfig.RootCAs = s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, s.URL, nil)
		r, err := (&http.Client{Transport: tr}).Do(req)
		if err == nil {
			r.Body.Close()
		}
		s.Close()
		if (err == nil) != (g == tls.X25519MLKEM768) || received.Load() != (err == nil) {
			t.Fatalf("group %v err %v received %v", g, err, received.Load())
		}
	}
}

func TestManagedResourceHost(t *testing.T) {
	for host, want := range map[string]bool{
		"q-test.qurl.site": true, "Q-TEST.QURL.SITE.LAYERV.XYZ.": true,
		"q-test.qurl.site.example.org": false, "notqurl.site": false,
		"customer.example": false, "nested.customer.qurl.site": false,
	} {
		if managed(host) != want {
			t.Errorf("managed(%q) want %t", host, want)
		}
	}
}
