// Package cfaccess verifies the JWT Cloudflare Access attaches to every request
// it lets through, so the dashboard can sign in the person Access already
// authenticated.
package cfaccess

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"xprem/config"

	"github.com/coreos/go-oidc/v3/oidc"
)

// Access forwards its token in this header to the origin, and sets this cookie
// on the browser.
const (
	tokenHeader = "Cf-Access-Jwt-Assertion"
	tokenCookie = "CF_Authorization"
)

// issuedAtLeeway tolerates clock skew between Cloudflare and this server.
const issuedAtLeeway = time.Minute

// ErrNoToken means the request carries no Access token at all: it did not come
// through Cloudflare Access.
var ErrNoToken = errors.New("no Cloudflare Access token on the request")

type Verifier struct {
	verifier            *oidc.IDTokenVerifier
	audiences           []string
	allowedEmailDomains []string
}

// NewVerifier fetches the team's signing keys lazily from
// <team>/cdn-cgi/access/certs, caching them and refetching on an unknown kid.
// ctx bounds the key set's lifetime, so it must outlive every request.
func NewVerifier(ctx context.Context, cfg config.CloudflareAccessConfig) *Verifier {
	ctx = oidc.ClientContext(ctx, &http.Client{Timeout: 10 * time.Second})
	keys := oidc.NewRemoteKeySet(ctx, cfg.TeamDomain+"/cdn-cgi/access/certs")
	return &Verifier{
		// The audience is an AUD tag list, not an OAuth client id: checked below.
		verifier:            oidc.NewVerifier(cfg.TeamDomain, keys, &oidc.Config{SkipClientIDCheck: true}),
		audiences:           cfg.Audiences,
		allowedEmailDomains: cfg.AllowedEmailDomains,
	}
}

// TokenFromRequest reads the Access token from its header, falling back to the
// cookie.
func TokenFromRequest(r *http.Request) string {
	if token := r.Header.Get(tokenHeader); token != "" {
		return token
	}
	if cookie, err := r.Cookie(tokenCookie); err == nil {
		return cookie.Value
	}
	return ""
}

// Verify checks signature, issuer, audience, expiry, not-before and issued-at,
// and returns the token's normalized email.
func (v *Verifier) Verify(ctx context.Context, rawToken string) (string, error) {
	if rawToken == "" {
		return "", ErrNoToken
	}
	token, err := v.verifier.Verify(ctx, rawToken)
	if err != nil {
		return "", fmt.Errorf("cloudflare access: %w", err)
	}
	if !slices.ContainsFunc(token.Audience, func(aud string) bool { return slices.Contains(v.audiences, aud) }) {
		return "", errors.New("cloudflare access: token audience is not an accepted AUD tag")
	}
	if token.IssuedAt.After(time.Now().Add(issuedAtLeeway)) {
		return "", errors.New("cloudflare access: token issued in the future")
	}
	var claims struct {
		Email string `json:"email"`
	}
	if err := token.Claims(&claims); err != nil {
		return "", fmt.Errorf("cloudflare access: %w", err)
	}
	email := strings.ToLower(strings.TrimSpace(claims.Email))
	at := strings.LastIndex(email, "@")
	// A service token carries no email and must never become a dashboard user.
	if at <= 0 || at == len(email)-1 {
		return "", errors.New("cloudflare access: token carries no email")
	}
	if len(v.allowedEmailDomains) > 0 && !slices.Contains(v.allowedEmailDomains, email[at+1:]) {
		return "", errors.New("cloudflare access: email domain is not allowed")
	}
	return email, nil
}
