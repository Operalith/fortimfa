package http

import (
	"errors"
	nethttp "net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Operalith/fortimfa/internal/store"
)

func (s *Server) adminAuthentication(w nethttp.ResponseWriter, r *nethttp.Request) {
	post := r.Method == nethttp.MethodPost
	if !post && r.Method != nethttp.MethodGet {
		w.WriteHeader(nethttp.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	ctx := r.Context()
	policy, err := s.cfg.Store.AuthenticationPolicy(ctx, s.cfg.AuthConfig)
	if err != nil {
		nethttp.Error(w, "Authentication policy unavailable.", nethttp.StatusServiceUnavailable)
		return
	}
	data := s.basePage(r, "Authentication policy")
	data.PolicyDialog = post || r.URL.Query().Get("edit") == "1"
	render := func(status int, problem string) {
		data.Policy = policy
		data.Error = problem
		if !post && r.URL.Query().Get("saved") == "1" {
			data.Notice = "Authentication policy saved and active."
		}
		s.render(w, status, "authentication", data)
	}
	if !post {
		render(nethttp.StatusOK, "")
		return
	}
	if r.FormValue("version") != strconv.FormatInt(policy.Version, 10) {
		render(nethttp.StatusConflict, "The policy changed. Review the current settings before saving.")
		return
	}

	issuer := strings.TrimSpace(r.FormValue("issuer"))
	skew, skewErr := strconv.Atoi(r.FormValue("skew"))
	attempts, attemptsErr := strconv.Atoi(r.FormValue("max_failed_attempts"))
	lockout, lockoutErr := time.ParseDuration(strings.TrimSpace(r.FormValue("lockout_duration")))
	rate, rateErr := strconv.Atoi(r.FormValue("rate_limit"))
	switch {
	case issuer == "" || utf8.RuneCountInString(issuer) > 100 || strings.ContainsAny(issuer, ":\x00\r\n"):
		render(nethttp.StatusBadRequest, "Enter an authenticator label of up to 100 characters without a colon.")
		return
	case skewErr != nil || skew < 0 || skew > 2:
		render(nethttp.StatusBadRequest, "Accept zero to two adjacent authenticator windows.")
		return
	case attemptsErr != nil || attempts < 1 || attempts > 20:
		render(nethttp.StatusBadRequest, "Set the failed-attempt limit between 1 and 20.")
		return
	case lockoutErr != nil || lockout < time.Second || lockout > 24*time.Hour:
		render(nethttp.StatusBadRequest, "Enter a lockout duration from 1s through 24h, such as 5m.")
		return
	case rateErr != nil || rate < 1 || rate > 1000:
		render(nethttp.StatusBadRequest, "Set the rate limit between 1 and 1000 per minute.")
		return
	}
	next := policy
	next.TOTPIssuer, next.TOTPSkew = issuer, uint(skew)
	next.MaxFailedAttempts, next.LockoutDuration, next.RateLimitPerMinute = attempts, lockout, rate
	if err := s.cfg.Store.SaveAuthenticationPolicy(ctx, next); err != nil {
		if errors.Is(err, store.ErrAuthenticationPolicyChanged) {
			current, readErr := s.cfg.Store.AuthenticationPolicy(ctx, s.cfg.AuthConfig)
			if readErr != nil {
				nethttp.Error(w, "Authentication policy unavailable.", nethttp.StatusServiceUnavailable)
				return
			}
			policy = current
			render(nethttp.StatusConflict, "The policy changed. Review the current settings before saving.")
		} else {
			render(nethttp.StatusInternalServerError, "Unable to save the authentication policy.")
		}
		return
	}
	_ = s.cfg.Store.Audit(ctx, "admin", data.Actor.ID, "authentication_policy.update", "authentication_policy", "", "success", remoteIP(r),
		map[string]any{"previous": policy.AuthConfig, "current": next.AuthConfig})
	nethttp.Redirect(w, r, "/admin/authentication?saved=1", nethttp.StatusSeeOther)
}
