package gcp

import (
	"context"
	"encoding/base64"
	"fmt"
	"log"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
	secretmanager "google.golang.org/api/secretmanager/v1"
)

const (
	secretCacheTTL      = 5 * time.Minute
	secretFailureTTL    = 30 * time.Second
	secretAccessTimeout = 10 * time.Second
)

var (
	secretManagerService *secretmanager.Service
	secretManagerErr     error
	initSecretManager    sync.Once

	secrets = &secretReader{read: readSecretVersion}
)

func getSecretManager() (*secretmanager.Service, error) {
	initSecretManager.Do(func() {
		opts, err := clientOptions()
		if err != nil {
			secretManagerErr = err
			return
		}
		secretManagerService, secretManagerErr = secretmanager.NewService(context.Background(), opts...)
		if secretManagerErr != nil {
			secretManagerErr = fmt.Errorf("error initializing Secret Manager client: %w", secretManagerErr)
		}
	})
	return secretManagerService, secretManagerErr
}

// FetchSecret reads one Secret Manager secret version, memoized for
// secretCacheTTL: signing paths call it per request.
//
// Unlike aws.FetchSecret it does not exit the process on failure, since one
// app's unreadable secret would otherwise stop the server for every app. It
// logs and returns "", which fails that app's signing the same way an
// unsealable mode=database key does.
func FetchSecret(versionName string) string {
	return secrets.fetch(versionName)
}

// secretReader caches each secret version separately. A failed read is cached
// too, for secretFailureTTL, so an outage costs one slow call per secret per
// secretFailureTTL rather than one per signing request, and a slow secret
// never holds up another.
type secretReader struct {
	read    func(ctx context.Context, versionName string) (string, error)
	flights singleflight.Group
	cache   sync.Map // version name -> cachedSecret
}

type cachedSecret struct {
	value     string // "" after a failed read
	expiresAt time.Time
}

func (r *secretReader) fetch(versionName string) string {
	if entry, ok := r.cache.Load(versionName); ok && time.Now().Before(entry.(cachedSecret).expiresAt) {
		return entry.(cachedSecret).value
	}
	// Concurrent callers for the same expired secret share one read.
	value, _, _ := r.flights.Do(versionName, func() (any, error) {
		ctx, cancel := context.WithTimeout(context.Background(), secretAccessTimeout)
		defer cancel()
		entry := cachedSecret{expiresAt: time.Now().Add(secretCacheTTL)}
		value, err := r.read(ctx, versionName)
		if err != nil {
			log.Printf("Failed to read secret %s: %v", versionName, err)
			entry.expiresAt = time.Now().Add(secretFailureTTL)
		} else {
			entry.value = value
		}
		r.cache.Store(versionName, entry)
		return entry.value, nil
	})
	return value.(string)
}

func readSecretVersion(ctx context.Context, versionName string) (string, error) {
	service, err := getSecretManager()
	if err != nil {
		return "", err
	}
	return accessSecretVersion(ctx, service, versionName)
}

func accessSecretVersion(ctx context.Context, service *secretmanager.Service, versionName string) (string, error) {
	resp, err := service.Projects.Secrets.Versions.Access(versionName).Context(ctx).Do()
	if err != nil {
		return "", err
	}
	if resp.Payload == nil {
		return "", fmt.Errorf("secret version %s has no payload", versionName)
	}
	data, err := base64.StdEncoding.DecodeString(resp.Payload.Data)
	if err != nil {
		return "", fmt.Errorf("secret version %s payload is not base64: %w", versionName, err)
	}
	return string(data), nil
}
