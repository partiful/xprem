package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"xprem/internal/auditlog"
	"xprem/internal/cfaccess"
	"xprem/internal/cfaccess/cfaccesstest"
	"xprem/internal/repository"
	"xprem/internal/services"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeAccessUserRepo is the users table keyed by email, reduced to what the
// Cloudflare Access sign-in touches.
type fakeAccessUserRepo struct {
	users map[string]repository.User
}

func (r *fakeAccessUserRepo) GetUserByEmail(_ context.Context, email string) (repository.User, error) {
	user, ok := r.users[email]
	if !ok {
		return repository.User{}, &repository.ErrResourceNotFound{Resource: "user", Identifier: email}
	}
	return user, nil
}

func (r *fakeAccessUserRepo) InsertUser(_ context.Context, params repository.InsertUserParameters) (repository.User, error) {
	user := repository.User{Id: params.ID, Email: params.Email, PasswordHash: params.PasswordHash, IsAdmin: params.IsAdmin, Enabled: params.Enabled}
	r.users[params.Email] = user
	return user, nil
}

func (r *fakeAccessUserRepo) TouchUserLastConnected(context.Context, string) error { return nil }
func (r *fakeAccessUserRepo) GetUserByID(context.Context, string) (repository.User, error) {
	panic("unused")
}
func (r *fakeAccessUserRepo) GetUsers(context.Context) ([]repository.User, error) { panic("unused") }
func (r *fakeAccessUserRepo) DeleteUserByID(context.Context, string) error        { panic("unused") }
func (r *fakeAccessUserRepo) UpdateUserPassword(context.Context, string, string) error {
	panic("unused")
}
func (r *fakeAccessUserRepo) UpdateUserIsAdmin(context.Context, string, bool) error {
	panic("unused")
}
func (r *fakeAccessUserRepo) UpdateUserEnabled(context.Context, string, bool) error {
	panic("unused")
}
func (r *fakeAccessUserRepo) BumpUserSessionVersion(context.Context, string) error { panic("unused") }

type accessFixture struct {
	issuer  *cfaccesstest.Issuer
	repo    *fakeAccessUserRepo
	auth    *services.DashboardAuthService
	handler *CloudflareAccessHandler
	events  []auditlog.Event
}

func newAccessFixture(t *testing.T) *accessFixture {
	t.Helper()
	t.Setenv("JWT_SECRET", "test-secret")
	t.Setenv("USE_DASHBOARD", "true")
	fixture := &accessFixture{issuer: cfaccesstest.NewIssuer(t), repo: &fakeAccessUserRepo{users: map[string]repository.User{}}}
	fixture.auth = services.NewDashboardAuthService(fixture.repo, &fakeLedger{tokens: map[string]repository.RefreshToken{}})
	fixture.auth.SetOnAuditEvent(func(_ context.Context, event auditlog.Event) { fixture.events = append(fixture.events, event) })
	verifier := cfaccess.NewVerifier(context.Background(), fixture.issuer.Config("partiful.com"))
	fixture.handler = NewCloudflareAccessHandler(verifier, fixture.auth)
	return fixture
}

func (f *accessFixture) signIn(t *testing.T, email string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "/auth/cloudflare-access", nil)
	request.Header.Set("Cf-Access-Jwt-Assertion", f.issuer.Sign(t, f.issuer.Claims(email), nil))
	recorder := httptest.NewRecorder()
	f.handler.LoginHandler(recorder, request)
	return recorder
}

func (f *accessFixture) requireSessionFor(t *testing.T, recorder *httptest.ResponseRecorder, user repository.User) {
	t.Helper()
	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	var session services.DashboardSession
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &session))
	principal, err := f.auth.ValidateSession(session.Token)
	require.NoError(t, err)
	assert.Equal(t, user.Id, principal.UserId)
	assert.Equal(t, user.IsAdmin, principal.IsAdmin)
	assert.NotEmpty(t, session.RefreshToken)
}

func TestCloudflareAccessCreatesANonAdminOnFirstSignIn(t *testing.T) {
	fixture := newAccessFixture(t)

	recorder := fixture.signIn(t, "New.Hire@partiful.com")

	user, ok := fixture.repo.users["new.hire@partiful.com"]
	require.True(t, ok)
	assert.False(t, user.IsAdmin)
	assert.True(t, user.Enabled)
	assert.Empty(t, user.PasswordHash)
	fixture.requireSessionFor(t, recorder, user)
	require.Len(t, fixture.events, 2)
	assert.Equal(t, auditlog.ActionUserCreated, fixture.events[0].Action)
	assert.Equal(t, auditlog.ActionUserLogin, fixture.events[1].Action)
	assert.Equal(t, auditlog.OutcomeSuccess, fixture.events[1].Outcome)
}

func TestCloudflareAccessSignsInAnExistingAccountWithItsRole(t *testing.T) {
	fixture := newAccessFixture(t)
	admin := repository.User{Id: "admin-1", Email: "eng@partiful.com", IsAdmin: true, Enabled: true}
	fixture.repo.users[admin.Email] = admin

	recorder := fixture.signIn(t, "eng@partiful.com")

	fixture.requireSessionFor(t, recorder, admin)
	assert.Len(t, fixture.repo.users, 1)
	require.Len(t, fixture.events, 1)
	assert.Equal(t, auditlog.ActionUserLogin, fixture.events[0].Action)
}

func TestCloudflareAccessRefusesADisabledAccount(t *testing.T) {
	fixture := newAccessFixture(t)
	fixture.repo.users["gone@partiful.com"] = repository.User{Id: "gone-1", Email: "gone@partiful.com", Enabled: false}

	recorder := fixture.signIn(t, "gone@partiful.com")

	assert.Equal(t, http.StatusForbidden, recorder.Code)
	assert.False(t, fixture.repo.users["gone@partiful.com"].Enabled)
	require.Len(t, fixture.events, 1)
	assert.Equal(t, auditlog.OutcomeFailure, fixture.events[0].Outcome)
}

func TestCloudflareAccessRefusesAnUnverifiedRequest(t *testing.T) {
	fixture := newAccessFixture(t)

	recorder := httptest.NewRecorder()
	fixture.handler.LoginHandler(recorder, httptest.NewRequest(http.MethodGet, "/auth/cloudflare-access", nil))
	assert.Equal(t, http.StatusUnauthorized, recorder.Code)

	assert.Equal(t, http.StatusUnauthorized, fixture.signIn(t, "outsider@gmail.com").Code)
	assert.Empty(t, fixture.repo.users)
}

func TestCloudflareAccessIsOffWithoutConfig(t *testing.T) {
	t.Setenv("USE_DASHBOARD", "true")
	handler := NewCloudflareAccessHandler(nil, nil)

	recorder := httptest.NewRecorder()
	handler.LoginHandler(recorder, httptest.NewRequest(http.MethodGet, "/auth/cloudflare-access", nil))
	assert.Equal(t, http.StatusNotFound, recorder.Code)

	recorder = httptest.NewRecorder()
	handler.ConfigHandler(recorder, httptest.NewRequest(http.MethodGet, "/auth/cloudflare-access/config", nil))
	assert.JSONEq(t, `{"enabled":false}`, recorder.Body.String())
}
