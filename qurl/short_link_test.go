package qurl

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestShortLinkResolutionAndVerification(t *testing.T) {
	original, trust, _ := generatedAcceptLink(t)
	short := "https://qurl.link/#s1." + shortLinkFingerprint(original)
	if len(short) != 65 {
		t.Fatalf("length=%d", len(short))
	}
	calls := 0
	doer := doerFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.String() != "https://api.layerv.ai/v1/short-links/resolve" || req.Method != http.MethodPost || req.Header.Get("Authorization") != "" {
			t.Fatal("credential sent to unexpected endpoint")
		}
		var body struct {
			Fingerprint string `json:"fingerprint"`
		}
		if json.NewDecoder(req.Body).Decode(&body) != nil || body.Fingerprint != shortLinkFingerprint(original) {
			t.Fatal("wrong fingerprint")
		}
		raw, _ := json.Marshal(map[string]any{"data": map[string]string{"qurl_link": original}})
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})
	cfg := Config{TrustStore: trust, RelayAllowlist: NewRelayAllowlist([]string{"never-allow.test"}), HTTPClient: doer}
	got, err := ResolveShortLink(t.Context(), short, cfg)
	if err != nil || got != original {
		t.Fatalf("resolve: %v", err)
	}
	if _, err = VerifyLink(got, trust); err != nil {
		t.Fatal(err)
	}
	// The normal opener must still enforce the relay allowlist after resolution.
	if _, err = EnterPortalWith(t.Context(), short, cfg); !errors.Is(err, ErrRelayURL) {
		t.Fatalf("post-resolution relay verification: %v", err)
	}
	if calls != 2 {
		t.Fatalf("unexpected network calls: %d", calls)
	}
}

func TestShortLinkRejectsSubstitutionAndMalformedResponses(t *testing.T) {
	original, _, _ := generatedAcceptLink(t)
	short := "https://qurl.link/#s1." + shortLinkFingerprint(original)
	for _, value := range []string{original + "x", "https://evil.test/#qv2t1.A.B.C", "https://qurl.link/#s1." + strings.Repeat("A", 43), ""} {
		t.Run(value[:min(20, len(value))], func(t *testing.T) {
			raw, _ := json.Marshal(map[string]any{"data": map[string]string{"qurl_link": value}})
			cfg := Config{HTTPClient: doerFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
			})}
			if _, err := ResolveShortLink(t.Context(), short, cfg); !errors.Is(err, ErrShortLink) {
				t.Fatalf("accepted substitution: %v", err)
			}
		})
	}
	for _, link := range []string{"https://evil.test/#s1." + shortLinkFingerprint(original), short + "=", short[:len(short)-1] + "B", "https://qurl.link/#s2." + shortLinkFingerprint(original)} {
		cfg := Config{HTTPClient: doerFunc(func(*http.Request) (*http.Response, error) {
			t.Fatal("malformed link caused network request")
			return nil, ErrShortLink
		})}
		if _, err := ResolveShortLink(t.Context(), link, cfg); !errors.Is(err, ErrShortLink) {
			t.Fatalf("accepted malformed link: %v", err)
		}
	}
}

func TestShortLinkDoesNotFollowRedirects(t *testing.T) {
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Location", "https://evil.test/")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	cfg := Config{HTTPClient: server.Client(), ShortLinks: &ShortLinkConfig{LinkOrigin: "https://qurl.link", ResolverURL: server.URL}}
	if _, err := ResolveShortLink(t.Context(), "https://qurl.link/#s1."+strings.Repeat("A", 43), cfg); !errors.Is(err, ErrShortLink) {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("followed redirect: %d", calls)
	}
}

func TestShortenLinkChecksTheReturnedCommitment(t *testing.T) {
	original, _, _ := generatedAcceptLink(t)
	expected := "https://qurl.link/#s1." + shortLinkFingerprint(original)
	for _, response := range []string{expected, expected + "x"} {
		t.Run(response[len(response)-4:], func(t *testing.T) {
			client, err := NewClient(BearerToken("test-key"), WithHTTPClient(doerFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path != "/v1/short-links" || req.Header.Get("Authorization") != "Bearer test-key" {
					t.Fatal("wrong authorized request")
				}
				var input struct {
					Link string `json:"qurl_link"`
				}
				if json.NewDecoder(req.Body).Decode(&input) != nil || input.Link != original {
					t.Fatal("changed original bytes")
				}
				raw, _ := json.Marshal(map[string]any{"data": map[string]string{"qurl_link": response}})
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(raw))), Header: make(http.Header)}, nil
			})))
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.ShortenLink(t.Context(), original)
			if response == expected {
				if err != nil || got != expected {
					t.Fatalf("shorten: %v", err)
				}
			} else if !errors.Is(err, ErrShortLink) {
				t.Fatal("accepted incorrect commitment")
			}
		})
	}
}

func TestShortLinkCommitmentVector(t *testing.T) {
	if shortLinkFingerprint("https://qurl.link/#qv2t1.1.1.1.YQ.Yg.Yw") != "HjzQ4YUb4dPBxs6pSqqdOwlnnQH5YlAAJEBRiQqmzho" {
		t.Fatal("short-link hash contract changed")
	}
}

func TestShortLinkClassificationAndCancellation(t *testing.T) {
	for link, want := range map[string]bool{
		"https://qurl.link/#s1." + strings.Repeat("A", 43): true,
		"https://qurl.link/#s20.invalid":                   true,
		"https://docs.example.test/page#s1-intro":          false,
		"https://docs.example.test/page#s3":                false,
	} {
		if IsCredentialLink(link) != want {
			t.Errorf("classification=%v", link)
		}
	}
	for _, deadline := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		if deadline {
			cancel()
			ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		} else {
			cancel()
		}
		cfg := Config{HTTPClient: doerFunc(func(req *http.Request) (*http.Response, error) { return nil, req.Context().Err() })}
		_, err := ResolveShortLink(ctx, "https://qurl.link/#s1."+strings.Repeat("A", 43), cfg)
		cancel()
		if !errors.Is(err, ErrShortLink) || !errors.Is(err, ctx.Err()) {
			t.Fatalf("lost cancellation: %v", err)
		}
	}
}

func TestPortalOpenerRetainsVerifiedShortLink(t *testing.T) {
	original, trust, _ := generatedAcceptLink(t)
	calls := 0
	cfg := Config{TrustStore: trust, HTTPClient: doerFunc(func(*http.Request) (*http.Response, error) {
		calls++
		raw, _ := json.Marshal(map[string]any{"data": map[string]string{"qurl_link": original}})
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})}
	opener, err := NewPortalOpener("https://qurl.link/#s1." + shortLinkFingerprint(original))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		link, resolveErr := opener.resolvedLink(t.Context(), cfg)
		if resolveErr != nil || link != original {
			t.Fatalf("resolve=%v", resolveErr)
		}
	}
	if calls != 1 {
		t.Fatalf("resolved %d times", calls)
	}
	if err = opener.Close(); err != nil {
		t.Fatal(err)
	}
	if opener.link != "" {
		t.Fatal("retained closed credential")
	}
}

func TestPortalOpenerShortLinkUsesConfiguredResolver(t *testing.T) {
	original, trust, _ := generatedAcceptLink(t)
	calls := 0
	cfg := Config{TrustStore: trust, Cells: unreachableCellCatalog(t, otherCellKeyB64(t)), HTTPClient: doerFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != "https://api.layerv.ai/v1/short-links/resolve" || r.Header.Get("Authorization") != "" {
			t.Fatal("unexpected resolver request")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"data":{"qurl_link":` + strconv.Quote(original) + `}}`)), Header: make(http.Header)}, nil
	})}
	opener, err := NewPortalOpener("https://qurl.link/#s1."+shortLinkFingerprint(original), WithPortalOpenerConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePortalOpener(t, opener) })
	if err = opener.Start(t.Context()); !errors.Is(err, ErrCellNotInCatalog) {
		t.Fatalf("open: %v", err)
	}
	if calls != 1 {
		t.Fatalf("resolver calls: %d", calls)
	}
}

func TestShortLinkCancellationDoesNotHideSubstitution(t *testing.T) {
	original, _, _ := generatedAcceptLink(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	raw, _ := json.Marshal(map[string]any{"data": map[string]string{"qurl_link": original + "x"}})
	cfg := Config{HTTPClient: doerFunc(func(*http.Request) (*http.Response, error) {
		cancel()
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})}
	_, err := ResolveShortLink(ctx, "https://qurl.link/#s1."+shortLinkFingerprint(original), cfg)
	if !errors.Is(err, ErrShortLink) || errors.Is(err, context.Canceled) {
		t.Fatalf("substitution classification: %v", err)
	}
}
