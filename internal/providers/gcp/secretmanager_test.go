package gcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/api/option"
	secretmanager "google.golang.org/api/secretmanager/v1"
)

const testVersionName = "projects/p/secrets/xprem-private/versions/3"

func newFakeSecretManager(t *testing.T, handler http.HandlerFunc) *secretmanager.Service {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	service, err := secretmanager.NewService(context.Background(),
		option.WithEndpoint(server.URL), option.WithoutAuthentication())
	require.NoError(t, err)
	return service
}

func TestAccessSecretVersionDecodesPayload(t *testing.T) {
	const pem = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"
	service := newFakeSecretManager(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/"+testVersionName+":access", r.URL.Path)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":    testVersionName,
			"payload": map[string]string{"data": base64.StdEncoding.EncodeToString([]byte(pem))},
		})
	})

	value, err := accessSecretVersion(context.Background(), service, testVersionName)
	require.NoError(t, err)
	assert.Equal(t, pem, value)
}

func TestAccessSecretVersionFailsWithoutPayload(t *testing.T) {
	service := newFakeSecretManager(t, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"name": testVersionName})
	})

	_, err := accessSecretVersion(context.Background(), service, testVersionName)
	assert.ErrorContains(t, err, "has no payload")
}

func TestSecretReaderCachesValues(t *testing.T) {
	var reads atomic.Int32
	reader := &secretReader{read: func(context.Context, string) (string, error) {
		reads.Add(1)
		return "pem", nil
	}}

	assert.Equal(t, "pem", reader.fetch(testVersionName))
	assert.Equal(t, "pem", reader.fetch(testVersionName))
	assert.Equal(t, int32(1), reads.Load())
}

func TestSecretReaderCachesFailures(t *testing.T) {
	var reads atomic.Int32
	reader := &secretReader{read: func(context.Context, string) (string, error) {
		reads.Add(1)
		return "", errors.New("permission denied")
	}}

	assert.Equal(t, "", reader.fetch(testVersionName))
	assert.Equal(t, "", reader.fetch(testVersionName))
	assert.Equal(t, int32(1), reads.Load())
}

func TestSecretReaderSlowSecretDoesNotBlockAnother(t *testing.T) {
	const slowVersionName = "projects/p/secrets/slow/versions/1"
	started, release := make(chan struct{}), make(chan struct{})
	reader := &secretReader{read: func(_ context.Context, versionName string) (string, error) {
		if versionName == slowVersionName {
			close(started)
			<-release
		}
		return versionName, nil
	}}
	defer close(release)

	go reader.fetch(slowVersionName)
	<-started
	done := make(chan string)
	go func() { done <- reader.fetch(testVersionName) }()
	select {
	case value := <-done:
		assert.Equal(t, testVersionName, value)
	case <-time.After(time.Second):
		t.Fatal("fetch waited on another secret's read")
	}
}

func TestAccessSecretVersionReturnsAPIErrors(t *testing.T) {
	service := newFakeSecretManager(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":403,"message":"Permission denied"}}`))
	})

	_, err := accessSecretVersion(context.Background(), service, testVersionName)
	assert.ErrorContains(t, err, "Permission denied")
}
