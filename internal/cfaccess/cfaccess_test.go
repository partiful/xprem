package cfaccess_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
	"xprem/internal/cfaccess"
	"xprem/internal/cfaccess/cfaccesstest"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVerify(t *testing.T) {
	issuer := cfaccesstest.NewIssuer(t)
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	cases := []struct {
		name           string
		mutate         func(jwt.MapClaims)
		key            *rsa.PrivateKey
		allowedDomains []string
		wantErr        bool
	}{
		{name: "valid token", mutate: func(jwt.MapClaims) {}},
		{name: "allowed domain", mutate: func(jwt.MapClaims) {}, allowedDomains: []string{"partiful.com"}},
		{name: "wrong audience", mutate: func(c jwt.MapClaims) { c["aud"] = []string{"someone-else"} }, wantErr: true},
		{name: "wrong issuer", mutate: func(c jwt.MapClaims) { c["iss"] = "https://evil.cloudflareaccess.com" }, wantErr: true},
		{name: "expired", mutate: func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Minute).Unix() }, wantErr: true},
		{name: "not yet valid", mutate: func(c jwt.MapClaims) { c["nbf"] = time.Now().Add(time.Hour).Unix() }, wantErr: true},
		{name: "issued in the future", mutate: func(c jwt.MapClaims) { c["iat"] = time.Now().Add(time.Hour).Unix() }, wantErr: true},
		{name: "bad signature", mutate: func(jwt.MapClaims) {}, key: otherKey, wantErr: true},
		{name: "missing email (service token)", mutate: func(c jwt.MapClaims) { delete(c, "email") }, wantErr: true},
		{name: "disallowed domain", mutate: func(jwt.MapClaims) {}, allowedDomains: []string{"example.com"}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			verifier := cfaccess.NewVerifier(context.Background(), issuer.Config(tc.allowedDomains...))
			claims := issuer.Claims("Jane@Partiful.com")
			tc.mutate(claims)

			email, err := verifier.Verify(context.Background(), issuer.Sign(t, claims, tc.key))

			if tc.wantErr {
				assert.Error(t, err)
				t.Log(err)
				assert.Empty(t, email)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "jane@partiful.com", email)
		})
	}
}

func TestVerifyWithoutToken(t *testing.T) {
	verifier := cfaccess.NewVerifier(context.Background(), cfaccesstest.NewIssuer(t).Config())
	_, err := verifier.Verify(context.Background(), "")
	assert.ErrorIs(t, err, cfaccess.ErrNoToken)
}

func TestTokenFromRequest(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	assert.Empty(t, cfaccess.TokenFromRequest(request))

	request.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: "from-cookie"})
	assert.Equal(t, "from-cookie", cfaccess.TokenFromRequest(request))

	request.Header.Set("Cf-Access-Jwt-Assertion", "from-header")
	assert.Equal(t, "from-header", cfaccess.TokenFromRequest(request))
}
