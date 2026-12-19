package qurl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/layervai/qurl-go/hybridhttp"
)

const (
	shortLinkPrefix   = "s1."
	shortLinkMaxBytes = 8192
)

// ErrShortLink reports malformed, unavailable, or substituted short links.
// Errors never include the credential or resolver response.
var ErrShortLink = errors.New("qurl: short link could not be verified")

// ShortLinkConfig pins resolution endpoints independently of received links.
// Nil uses the production qurl.link and api.layerv.ai endpoints.
type ShortLinkConfig struct {
	LinkOrigin  string
	ResolverURL string
}

func declaresShortLink(link string) bool {
	_, fragment, found := strings.Cut(link, "#")
	version, _, dot := strings.Cut(fragment, ".")
	if !found || !dot || len(version) < 2 || version[0] != 's' {
		return false
	}
	for _, digit := range version[1:] {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

func shortLinkFingerprint(link string) string {
	hash := sha256.Sum256([]byte("NHP-QURL-SHORT-V1\x00" + link))
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

func shortLinkID(link string, config *ShortLinkConfig) (string, string, error) {
	origin, endpoint := "https://qurl.link", "https://api.layerv.ai/v1/short-links/resolve"
	if config != nil {
		origin, endpoint = config.LinkOrigin, config.ResolverURL
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", "", ErrShortLink
	}
	u, err = url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", ErrShortLink
	}
	prefix := origin + "/#" + shortLinkPrefix
	if !strings.HasPrefix(link, prefix) || len(link) != len(prefix)+43 {
		return "", "", ErrShortLink
	}
	id := strings.TrimPrefix(link, prefix)
	raw, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != id {
		return "", "", ErrShortLink
	}
	return id, endpoint, nil
}

// ResolveShortLink retrieves and checks the exact original link. It does not
// verify the issuer or request access; EnterPortalWith does both afterwards.
func ResolveShortLink(ctx context.Context, link string, cfg Config) (string, error) {
	if ctx == nil {
		return "", ErrShortLink
	}
	id, endpoint, err := shortLinkID(link, cfg.ShortLinks)
	if err != nil {
		return "", ErrShortLink
	}
	body, _ := json.Marshal(struct {
		Fingerprint string `json:"fingerprint"`
	}{id})
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", ErrShortLink
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Transport: hybridhttp.Transport{}, Timeout: 15 * time.Second, CheckRedirect: refuseRedirects}
	}
	if concrete, ok := client.(*http.Client); ok {
		clone := *concrete
		clone.CheckRedirect = refuseRedirects
		clone.Jar = nil
		client = &clone
	}
	response, err := client.Do(req)
	if err != nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		if ctx.Err() != nil {
			return "", fmt.Errorf("%w: %w", ErrShortLink, ctx.Err())
		}
		return "", ErrShortLink
	}
	if response == nil || response.Body == nil {
		return "", ErrShortLink
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return "", ErrShortLink
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, shortLinkMaxBytes*2+1))
	if err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("%w: %w", ErrShortLink, ctx.Err())
		}
		return "", ErrShortLink
	}
	if len(raw) > shortLinkMaxBytes*2 {
		return "", ErrShortLink
	}
	var envelope struct {
		Data struct {
			Link string `json:"qurl_link"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &envelope) != nil || len(envelope.Data.Link) > shortLinkMaxBytes {
		return "", ErrShortLink
	}
	original := envelope.Data.Link
	origin := "https://qurl.link"
	if cfg.ShortLinks != nil {
		origin = cfg.ShortLinks.LinkOrigin
	}
	if !strings.HasPrefix(original, origin+"/#qv2t1.") || subtle.ConstantTimeCompare([]byte(shortLinkFingerprint(original)), []byte(id)) != 1 {
		return "", ErrShortLink
	}
	return original, nil
}

// ShortenLink creates a shorter form of an access link owned by this client.
// It checks the returned commitment locally; no access is requested.
func (c *Client) ShortenLink(ctx context.Context, link string) (string, error) {
	if c == nil {
		return "", ErrInvalidClientConfig
	}
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "/" || u.RawQuery != "" || !strings.HasPrefix(link, "https://"+u.Host+"/#qv2t1.") || len(link) > shortLinkMaxBytes {
		return "", ErrShortLink
	}
	var response struct {
		Data struct {
			Link string `json:"qurl_link"`
		} `json:"data"`
	}
	if err = c.doJSONStatus(ctx, http.MethodPost, "/v1/short-links", struct {
		Link string `json:"qurl_link"`
	}{link}, &response, http.StatusOK); err != nil {
		return "", err
	}
	expected := "https://" + u.Host + "/#" + shortLinkPrefix + shortLinkFingerprint(link)
	if response.Data.Link != expected {
		return "", ErrShortLink
	}
	return response.Data.Link, nil
}
