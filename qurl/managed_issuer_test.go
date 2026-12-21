//go:build go1.27

package qurl

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIssuerProofManaged(t *testing.T) {
	id, der, _ := cridKeyMatchFixture(t)
	for _, base := range []string{"https://api.layerv.ai", "https://api.layerv.xyz"} {
		for _, method := range []string{"create", "mint", "share"} {
			for _, proof := range []string{"", "AA=="} {
				t.Run(base+"/"+method+"/"+proof, func(t *testing.T) {
					calls := 0
					c, err := NewClient(BearerToken("lv_test_123"), WithBaseURL(base), WithHTTPClient(doerFunc(func(req *http.Request) (*http.Response, error) {
						calls++
						var body struct {
							Proof bool `json:"include_issuer_proof"`
						}
						if json.NewDecoder(req.Body).Decode(&body) != nil || !body.Proof {
							t.Fatal("proof not requested")
						}
						data := map[string]string{"crid": id, "resource_id": base64.RawURLEncoding.EncodeToString(der), "qurl": "secret-link", "qurl_link": "secret-link"}
						if proof != "" {
							data["issuer_proof_v1"] = proof
						}
						w := httptest.NewRecorder()
						w.Header().Set("Content-Type", "application/json")
						if e := json.NewEncoder(w).Encode(map[string]any{"data": data}); e != nil {
							t.Fatal(e)
						}
						return w.Result(), nil
					})))
					if err != nil {
						t.Fatal(err)
					}
					var p *Portal
					var r *Resource
					var s *ShareLink
					switch method {
					case "create":
						p, r, err = c.CreatePortalForURL(t.Context(), "https://example.com")
					case "mint":
						p, err = c.CreatePortal(t.Context(), &Resource{CRID: id})
					case "share":
						s, err = c.ShareResource(t.Context(), id, nil)
					}
					if calls != 1 || p != nil || r != nil || s != nil || !errors.Is(err, ErrSignature) || !errors.Is(err, ErrAPIRequestOutcomeUnknown) || strings.Contains(err.Error(), "secret-link") {
						t.Fatalf("calls=%d err=%v", calls, err)
					}
				})
			}
		}
	}
	for _, base := range []string{"https://api.layerv.ai.example.com", "https://api.layerv.xyz@example.org", "https://example.com"} {
		if ManagedIssuerVerifier(base) != nil {
			t.Fatal("matched custom deployment", base)
		}
	}
}
