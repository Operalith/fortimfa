package http

import (
	nethttp "net/http"
	"net/url"
	"time"

	"github.com/Operalith/fortimfa/internal/security"
)

func (s *Server) portalRoutes(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method == nethttp.MethodPost && (!s.validCSRF(r) || !s.sameOriginPost(r)) {
		nethttp.Error(w, "invalid CSRF token", 403)
		return
	}
	switch r.URL.Path {
	case "/portal/":
		s.portalHome(w, r)
	case "/portal/enroll/start":
		s.portalEnrollStart(w, r)
	case "/portal/enroll":
		s.portalEnroll(w, r)
	case "/portal/enroll/qr":
		s.portalQR(w, r)
	case "/portal/enroll/confirm":
		s.portalConfirm(w, r)
	case "/portal/recovery/regenerate":
		s.portalRegenerate(w, r)
	default:
		nethttp.NotFound(w, r)
	}
}
func (s *Server) portalHome(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodGet {
		w.WriteHeader(405)
		return
	}
	a := actorFrom(r)
	data := s.basePage(r, "My MFA")
	user, err := s.cfg.Store.UserByID(r.Context(), a.ID)
	if err != nil {
		nethttp.Error(w, "user unavailable", 500)
		return
	}
	data.User = user
	mfa, err := s.cfg.Store.MFA(r.Context(), a.ID)
	if err == nil {
		data.MFA = mfa
	}
	events, _ := s.cfg.Store.ListAuthEvents(r.Context(), a.ID, 20, 0)
	data.AuthEvents = events
	s.render(w, 200, "portal", data)
}
func (s *Server) portalEnrollStart(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodPost {
		w.WriteHeader(405)
		return
	}
	a := actorFrom(r)
	policy, err := s.cfg.Store.AuthenticationPolicy(r.Context(), s.cfg.AuthConfig)
	if err != nil {
		nethttp.Error(w, "Authentication policy unavailable.", nethttp.StatusServiceUnavailable)
		return
	}
	enrollment, err := s.cfg.TOTP.WithPolicy(policy.TOTPIssuer, policy.TOTPSkew).Begin(a.Username)
	if err != nil {
		nethttp.Error(w, "unable to begin enrollment", 500)
		return
	}
	if err := s.cfg.Store.BeginEnrollment(r.Context(), a.ID, enrollment.SecretCiphertext, policy.TOTPIssuer); err != nil {
		nethttp.Error(w, "unable to save enrollment", 500)
		return
	}
	_ = s.cfg.Store.Audit(r.Context(), "user", a.ID, "mfa.enrollment_started", "user", a.ID, "success", remoteIP(r), nil)
	nethttp.Redirect(w, r, "/portal/enroll", 303)
}
func (s *Server) portalEnroll(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodGet {
		w.WriteHeader(405)
		return
	}
	a := actorFrom(r)
	mfa, err := s.cfg.Store.MFA(r.Context(), a.ID)
	if err != nil || mfa.PendingSecretCiphertext == "" {
		nethttp.Redirect(w, r, "/portal/", 303)
		return
	}
	uri, err := s.cfg.TOTP.WithPolicy(mfa.Issuer, 0).URI(a.Username, mfa.PendingSecretCiphertext)
	if err != nil {
		nethttp.Error(w, "unable to load enrollment", 500)
		return
	}
	parsed, _ := url.Parse(uri)
	data := s.basePage(r, "Enroll authenticator")
	data.ManualSecret = parsed.Query().Get("secret")
	s.render(w, 200, "enroll", data)
}
func (s *Server) portalQR(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodGet {
		w.WriteHeader(405)
		return
	}
	a := actorFrom(r)
	mfa, err := s.cfg.Store.MFA(r.Context(), a.ID)
	if err != nil || mfa.PendingSecretCiphertext == "" {
		nethttp.NotFound(w, r)
		return
	}
	uri, err := s.cfg.TOTP.WithPolicy(mfa.Issuer, 0).URI(a.Username, mfa.PendingSecretCiphertext)
	if err != nil {
		nethttp.Error(w, "QR unavailable", 500)
		return
	}
	png, err := security.QRCode(uri, 320)
	if err != nil {
		nethttp.Error(w, "QR unavailable", 500)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(png)
}
func (s *Server) portalConfirm(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodPost {
		w.WriteHeader(405)
		return
	}
	a := actorFrom(r)
	mfa, err := s.cfg.Store.MFA(r.Context(), a.ID)
	if err != nil || mfa.PendingSecretCiphertext == "" {
		nethttp.Error(w, "no pending enrollment", 400)
		return
	}
	policy, err := s.cfg.Store.AuthenticationPolicy(r.Context(), s.cfg.AuthConfig)
	if err != nil {
		nethttp.Error(w, "Authentication policy unavailable.", nethttp.StatusServiceUnavailable)
		return
	}
	totp := s.cfg.TOTP.WithPolicy(mfa.Issuer, policy.TOTPSkew)
	confirmedStep, ok := totp.Verify(mfa.PendingSecretCiphertext, r.FormValue("otp"), time.Now())
	if !ok {
		data := s.basePage(r, "Enroll authenticator")
		data.Error = "The code is invalid or expired."
		uri, _ := totp.URI(a.Username, mfa.PendingSecretCiphertext)
		parsed, _ := url.Parse(uri)
		data.ManualSecret = parsed.Query().Get("secret")
		s.render(w, 400, "enroll", data)
		return
	}
	codes, hashes, err := security.GenerateRecoveryCodes(10)
	if err != nil {
		nethttp.Error(w, "unable to generate recovery codes", 500)
		return
	}
	if err := s.cfg.Store.ActivateEnrollment(r.Context(), a.ID, confirmedStep, hashes); err != nil {
		nethttp.Error(w, "unable to activate MFA", 500)
		return
	}
	_ = s.cfg.Store.Audit(r.Context(), "user", a.ID, "mfa.enrolled", "user", a.ID, "success", remoteIP(r), nil)
	data := s.basePage(r, "Recovery codes")
	data.RecoveryCodes = codes
	s.render(w, 200, "recovery", data)
}
func (s *Server) portalRegenerate(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodPost {
		w.WriteHeader(405)
		return
	}
	a := actorFrom(r)
	mfa, err := s.cfg.Store.MFA(r.Context(), a.ID)
	if err != nil || mfa.Status != "active" {
		nethttp.Error(w, "MFA is not active", 400)
		return
	}
	policy, err := s.cfg.Store.AuthenticationPolicy(r.Context(), s.cfg.AuthConfig)
	if err != nil {
		nethttp.Error(w, "Authentication policy unavailable.", nethttp.StatusServiceUnavailable)
		return
	}
	step, ok := s.cfg.TOTP.WithPolicy(mfa.Issuer, policy.TOTPSkew).Verify(mfa.SecretCiphertext, r.FormValue("otp"), time.Now())
	if !ok {
		nethttp.Error(w, "invalid authenticator code", 403)
		return
	}
	consumed, err := s.cfg.Store.ConsumeTOTPStep(r.Context(), a.ID, step)
	if err != nil || !consumed {
		nethttp.Error(w, "code already used", 403)
		return
	}
	codes, hashes, err := security.GenerateRecoveryCodes(10)
	if err != nil {
		nethttp.Error(w, "unable to generate recovery codes", 500)
		return
	}
	if err := s.cfg.Store.ReplaceRecoveryCodes(r.Context(), a.ID, hashes); err != nil {
		nethttp.Error(w, "unable to replace recovery codes", 500)
		return
	}
	_ = s.cfg.Store.Audit(r.Context(), "user", a.ID, "recovery_codes.regenerated", "user", a.ID, "success", remoteIP(r), nil)
	data := s.basePage(r, "Recovery codes")
	data.RecoveryCodes = codes
	s.render(w, 200, "recovery", data)
}
