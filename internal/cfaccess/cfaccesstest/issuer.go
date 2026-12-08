// Package cfaccesstest stands in for a Cloudflare Access team in tests: a JWKS
// endpoint at <team>/cdn-cgi/access/certs and tokens signed by its key.
package cfaccesstest

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
	"xprem/config"

	"github.com/golang-jwt/jwt/v5"
)

const (
	KeyID = "test-key"
	AUD   = "test-aud"
)

type Issuer struct {
	Key    *rsa.PrivateKey
	Server *httptest.Server
}

func NewIssuer(t *testing.T) *Issuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "alg": "RS256", "use": "sig", "kid": KeyID,
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}}
	mux := http.NewServeMux()
	mux.HandleFunc("/cdn-cgi/access/certs", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jwks)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return &Issuer{Key: key, Server: server}
}

func (i *Issuer) Config(allowedEmailDomains ...string) config.CloudflareAccessConfig {
	return config.CloudflareAccessConfig{
		TeamDomain:          i.Server.URL,
		Audiences:           []string{"other-aud", AUD},
		AllowedEmailDomains: allowedEmailDomains,
	}
}

// Claims are those of a valid identity token for email, ready to be tweaked.
func (i *Issuer) Claims(email string) jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{
		"iss":   i.Server.URL,
		"aud":   []string{AUD},
		"sub":   "access-user-id",
		"email": email,
		"iat":   now.Unix(),
		"nbf":   now.Unix(),
		"exp":   now.Add(time.Hour).Unix(),
	}
}

// Sign signs claims with key (the issuer's own when nil) under KeyID.
func (i *Issuer) Sign(t *testing.T, claims jwt.MapClaims, key *rsa.PrivateKey) string {
	t.Helper()
	if key == nil {
		key = i.Key
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = KeyID
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}
