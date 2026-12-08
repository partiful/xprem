package handlers

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"xprem/internal/cfaccess"
	"xprem/internal/dashboard"
	"xprem/internal/handlers"
	"xprem/internal/services"
)

// CloudflareAccessHandler signs into the dashboard whoever Cloudflare Access
// let through, on the strength of the Access JWT alone.
type CloudflareAccessHandler struct {
	// nil when CF_ACCESS_TEAM_DOMAIN / CF_ACCESS_AUD are unset: the feature is off.
	verifier             *cfaccess.Verifier
	dashboardAuthService *services.DashboardAuthService
}

func NewCloudflareAccessHandler(verifier *cfaccess.Verifier, dashboardAuthService *services.DashboardAuthService) *CloudflareAccessHandler {
	return &CloudflareAccessHandler{verifier: verifier, dashboardAuthService: dashboardAuthService}
}

func (h *CloudflareAccessHandler) enabled() bool {
	return h.verifier != nil && dashboard.IsDashboardEnabled()
}

// ConfigHandler tells the login page whether to offer the Access sign-in.
func (h *CloudflareAccessHandler) ConfigHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"enabled": h.enabled()})
}

func (h *CloudflareAccessHandler) LoginHandler(w http.ResponseWriter, r *http.Request) {
	if !h.enabled() {
		handlers.RenderError(w, http.StatusNotFound, "Cloudflare Access sign-in is disabled")
		return
	}
	email, err := h.verifier.Verify(r.Context(), cfaccess.TokenFromRequest(r))
	if err != nil {
		// Verifier errors never carry the token or the email.
		log.Printf("[AUTH] Cloudflare Access sign-in refused: %v", err)
		handlers.RenderError(w, http.StatusUnauthorized, "Cloudflare Access did not vouch for this request")
		return
	}
	session, err := h.dashboardAuthService.LoginWithCloudflareAccess(r.Context(), email)
	if err != nil {
		if errors.Is(err, services.ErrAccountPendingApproval) {
			handlers.RenderError(w, http.StatusForbidden, err.Error())
			return
		}
		log.Printf("[AUTH] Cloudflare Access sign-in failed: %v", err)
		handlers.RenderError(w, http.StatusInternalServerError, "Could not sign in, try again later")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(session)
}
