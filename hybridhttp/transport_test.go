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
	r, _ := http.NewRequest("GET", "http://api.layerv.ai", nil)
	if _, err := (Transport{}).RoundTrip(r); err == nil {
		t.Fatal("cleartext allowed")
	}
}
func TestNegotiation(t *testing.T) {
	for _, g := range []tls.CurveID{tls.X25519, tls.X25519MLKEM768} {
		var received atomic.Bool
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received.Store(true) }))
		s.TLS = &tls.Config{CurvePreferences: []tls.CurveID{g}}
		s.StartTLS()
		tr := strict()
		tr.TLSClientConfig.RootCAs = s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
		r, err := (&http.Client{Transport: tr}).Get(s.URL)
		if err == nil {
			r.Body.Close()
		}
		s.Close()
		if (err == nil) != (g == tls.X25519MLKEM768) || received.Load() != (err == nil) {
			t.Fatalf("group %v err %v received %v", g, err, received.Load())
		}
	}
}
