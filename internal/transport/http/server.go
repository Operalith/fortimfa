package http

import (
	"context"
	"crypto/hmac"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	nethttp "net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Operalith/fortimfa/internal/auth"
	"github.com/Operalith/fortimfa/internal/config"
	"github.com/Operalith/fortimfa/internal/observability"
	"github.com/Operalith/fortimfa/internal/platform/cache"
	"github.com/Operalith/fortimfa/internal/security"
	"github.com/Operalith/fortimfa/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

//go:embed templates/*.html static/*
var assets embed.FS

type Config struct {
	Name           string
	Env            string
	Host           string
	Port           int
	PublicURL      string
	TrustedProxies []netip.Addr
	Logger         *slog.Logger
	DB             *pgxpool.Pool
	Redis          *redis.Client
	Store          *store.Store
	Auth           *auth.Service
	Cipher         *security.Cipher
	TOTP           *security.TOTP
	Security       config.SecurityConfig
	AuthConfig     config.AuthConfig
	Radius         config.RadiusConfig
	Metrics        *observability.Metrics
}

type Server struct {
	cfg               Config
	server            *nethttp.Server
	templates         *template.Template
	hmacKey           []byte
	dummyPasswordHash string
}

func NewServer(cfg Config) (*Server, error) {
	templates, err := template.New("pages").Funcs(template.FuncMap{
		"timefmt": func(location *time.Location, t time.Time) string {
			return t.In(location).Format("2006-01-02 15:04:05 -07:00")
		},
		"eq": func(a, b string) bool { return a == b },
	}).ParseFS(assets, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("parse templates: %w", err)
	}
	hmacKey, err := security.DecodeHMACKey(cfg.Security.SessionHMACKey)
	if err != nil {
		return nil, err
	}
	dummyPasswordHash, _ := security.HashPassword("fortimfa admin dummy only")
	s := &Server{cfg: cfg, templates: templates, hmacKey: hmacKey, dummyPasswordHash: dummyPasswordHash}
	mux := nethttp.NewServeMux()
	s.registerRoutes(mux)
	s.server = &nethttp.Server{Addr: fmt.Sprintf("%s:%d", cfg.Host, cfg.Port), Handler: s.middleware(mux), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
	return s, nil
}

func (s *Server) Start() error {
	s.cfg.Logger.Info("http server starting", "addr", s.server.Addr)
	err := s.server.ListenAndServe()
	if errors.Is(err, nethttp.ErrServerClosed) {
		return nil
	}
	return err
}
func (s *Server) Shutdown(ctx context.Context) error { return s.server.Shutdown(ctx) }

// Handler exposes the fully wrapped HTTP handler for integration tests.
func (s *Server) Handler() nethttp.Handler { return s.server.Handler }

func (s *Server) registerRoutes(mux *nethttp.ServeMux) {
	mux.Handle("/static/", nethttp.FileServerFS(assets))
	mux.HandleFunc("/health", s.health)
	mux.HandleFunc("/healthz", s.healthz)
	mux.HandleFunc("/readyz", s.readyz)
	mux.HandleFunc("/metrics", s.metrics)
	mux.HandleFunc("/admin/login", s.adminLogin)
	mux.HandleFunc("/admin/logout", s.adminLogout)
	mux.HandleFunc("/admin/", s.requireAdmin(s.adminRoutes))
	mux.HandleFunc("/portal/login", s.portalLogin)
	mux.HandleFunc("/portal/logout", s.portalLogout)
	mux.HandleFunc("/portal/", s.requireUser(s.portalRoutes))
	mux.HandleFunc("/", func(w nethttp.ResponseWriter, r *nethttp.Request) {
		if r.URL.Path != "/" {
			nethttp.NotFound(w, r)
			return
		}
		nethttp.Redirect(w, r, "/admin/", nethttp.StatusSeeOther)
	})
}

func (s *Server) middleware(next nethttp.Handler) nethttp.Handler {
	return nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		r = r.WithContext(context.WithValue(r.Context(), clientIPKey{}, clientIP(r, s.cfg.TrustedProxies)))
		requestID, _ := security.RandomToken(12)
		if strings.HasPrefix(r.URL.Path, "/admin/") || strings.HasPrefix(r.URL.Path, "/portal/") {
			w.Header().Set("Cache-Control", "private, no-store")
		}
		w.Header().Set("X-Request-ID", requestID)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		// Form navigation under no-referrer can send a null Origin even on the same site.
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		if s.cfg.Env == "production" {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		r.Body = nethttp.MaxBytesReader(w, r.Body, 1<<20)
		defer func() {
			if recovered := recover(); recovered != nil {
				s.cfg.Logger.Error("panic recovered", "request_id", requestID, "path", r.URL.Path)
				nethttp.Error(w, "internal server error", nethttp.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type actorContextKey struct{}
type actor struct {
	Type         string
	ID           string
	Username     string
	Role         string
	SessionToken string
}

func (s *Server) requireAdmin(next nethttp.HandlerFunc) nethttp.HandlerFunc {
	return func(w nethttp.ResponseWriter, r *nethttp.Request) {
		a, ok := s.authenticatedActor(r, "admin", "fortimfa_admin")
		if !ok {
			nethttp.Redirect(w, r, "/admin/login", nethttp.StatusSeeOther)
			return
		}
		admin, err := s.cfg.Store.AdminByID(r.Context(), a.ID)
		if err != nil || !admin.IsActive {
			s.clearCookie(w, "fortimfa_admin")
			nethttp.Redirect(w, r, "/admin/login", nethttp.StatusSeeOther)
			return
		}
		a.Username = admin.Username
		a.Role = admin.Role
		next(w, r.WithContext(context.WithValue(r.Context(), actorContextKey{}, a)))
	}
}
func (s *Server) requireUser(next nethttp.HandlerFunc) nethttp.HandlerFunc {
	return func(w nethttp.ResponseWriter, r *nethttp.Request) {
		a, ok := s.authenticatedActor(r, "user", "fortimfa_user")
		if !ok {
			nethttp.Redirect(w, r, "/portal/login", nethttp.StatusSeeOther)
			return
		}
		user, err := s.cfg.Store.UserByID(r.Context(), a.ID)
		if err != nil || user.Status == "disabled" {
			s.clearCookie(w, "fortimfa_user")
			nethttp.Redirect(w, r, "/portal/login", nethttp.StatusSeeOther)
			return
		}
		a.Username = user.Username
		next(w, r.WithContext(context.WithValue(r.Context(), actorContextKey{}, a)))
	}
}
func (s *Server) authenticatedActor(r *nethttp.Request, actorType, cookieName string) (actor, bool) {
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		return actor{}, false
	}
	session, err := s.cfg.Store.SessionByToken(r.Context(), security.TokenHash(cookie.Value), actorType)
	if err != nil {
		return actor{}, false
	}
	return actor{Type: actorType, ID: session.ActorID, SessionToken: cookie.Value}, true
}
func actorFrom(r *nethttp.Request) actor {
	value, _ := r.Context().Value(actorContextKey{}).(actor)
	return value
}

func (s *Server) newSession(w nethttp.ResponseWriter, r *nethttp.Request, actorType, actorID, cookieName, verifiedAdminHash string) error {
	token, err := security.RandomToken(32)
	if err != nil {
		return err
	}
	if actorType == "admin" {
		err = s.cfg.Store.CreateAdminSession(r.Context(), security.TokenHash(token), actorID, verifiedAdminHash, remoteIP(r), r.UserAgent(), s.cfg.Security.SessionTTL)
	} else {
		err = s.cfg.Store.CreateUserSession(r.Context(), security.TokenHash(token), actorID, remoteIP(r), r.UserAgent(), s.cfg.Security.SessionTTL)
	}
	if err != nil {
		return err
	}
	nethttp.SetCookie(w, &nethttp.Cookie{Name: cookieName, Value: token, Path: "/", HttpOnly: true, Secure: s.cfg.Security.CookieSecure, SameSite: nethttp.SameSiteStrictMode, MaxAge: int(s.cfg.Security.SessionTTL.Seconds())})
	return nil
}
func (s *Server) csrf(r *nethttp.Request) string {
	a := actorFrom(r)
	return security.CSRFToken(s.hmacKey, a.SessionToken)
}
func (s *Server) validCSRF(r *nethttp.Request) bool {
	expected := s.csrf(r)
	actual := r.FormValue("_csrf")
	return hmac.Equal([]byte(expected), []byte(actual))
}
func (s *Server) clearCookie(w nethttp.ResponseWriter, name string) {
	nethttp.SetCookie(w, &nethttp.Cookie{Name: name, Value: "", Path: "/", HttpOnly: true, Secure: s.cfg.Security.CookieSecure, SameSite: nethttp.SameSiteStrictMode, MaxAge: -1})
}

type clientIPKey struct{}

func remoteIP(r *nethttp.Request) string {
	ip, _ := r.Context().Value(clientIPKey{}).(string)
	return ip
}

func clientIP(r *nethttp.Request, trustedProxies []netip.Addr) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	peer = peer.WithZone("").Unmap()
	// A trusted edge proxy must overwrite the header with its observed client address.
	if values := r.Header.Values("X-Forwarded-For"); slices.Contains(trustedProxies, peer) && len(values) == 1 {
		if ip, err := netip.ParseAddr(strings.TrimSpace(values[0])); err == nil && ip.Zone() == "" && !ip.Unmap().IsUnspecified() {
			return ip.Unmap().String()
		}
	}
	return peer.String()
}

type pageData struct {
	Title              string
	Section            string
	Actor              actor
	CSRF               string
	Error              string
	Notice             string
	AdminAccounts      []store.Admin
	NewAdmin           store.Admin
	AddAdmin           bool
	Policy             store.AuthenticationPolicy
	PolicyDialog       bool
	AuthNavigation     auditNavigation
	AuditNavigation    auditNavigation
	Dashboard          store.Dashboard
	Users              []store.User
	Query              string
	Registration       adRegistration
	DirectorySources   []store.DirectorySource
	Directory          store.DirectorySource
	DirectoryDialog    bool
	GroupMappings      groupMappingsPage
	MappedADGroups     []store.ADGroupMappingSummary
	User               store.User
	MFA                store.MFACredential
	AuthEvents         []store.AuthEvent
	AuditEvents        []store.AuditEvent
	LogLocation        *time.Location
	RadiusClients      []store.RadiusClient
	RadiusClient       store.RadiusClient
	RadiusDialog       bool
	RadiusPolicy       store.RadiusPolicy
	RadiusPolicyDialog bool
	RecoveryCodes      []string
	ManualSecret       string
	Config             Config
}

func (s *Server) render(w nethttp.ResponseWriter, status int, page string, data pageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.templates.ExecuteTemplate(w, page, data); err != nil {
		s.cfg.Logger.Error("render template failed", "page", page, "error", err.Error())
	}
}

func (s *Server) healthz(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodGet {
		w.WriteHeader(nethttp.StatusMethodNotAllowed)
		return
	}
	jsonResponse(w, nethttp.StatusOK, `{"status":"ok"}`)
}
func (s *Server) health(w nethttp.ResponseWriter, r *nethttp.Request) { s.readyz(w, r) }
func (s *Server) readyz(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodGet {
		w.WriteHeader(nethttp.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	postgresStatus := "up"
	redisStatus := "up"
	status := nethttp.StatusOK
	if s.cfg.DB == nil || s.cfg.DB.Ping(ctx) != nil {
		postgresStatus = "down"
		status = nethttp.StatusServiceUnavailable
	}
	if s.cfg.Redis == nil || s.cfg.Redis.Ping(ctx).Err() != nil {
		redisStatus = "down"
		status = nethttp.StatusServiceUnavailable
	}
	overall := "ok"
	if status != nethttp.StatusOK {
		overall = "degraded"
	}
	jsonResponse(w, status, fmt.Sprintf(`{"status":%q,"dependencies":{"postgres":%q,"redis":%q}}`, overall, postgresStatus, redisStatus))
}
func (s *Server) metrics(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodGet {
		w.WriteHeader(nethttp.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	s.cfg.Metrics.WritePrometheus(w)
}
func jsonResponse(w nethttp.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body + "\n"))
}

func (s *Server) adminLogin(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method == nethttp.MethodGet {
		data := pageData{Title: "Admin login"}
		if r.URL.Query().Get("password_changed") == "1" {
			data.Notice = "Password changed. Sign in with the new password."
		}
		s.render(w, nethttp.StatusOK, "login", data)
		return
	}
	if r.Method != nethttp.MethodPost {
		w.WriteHeader(nethttp.StatusMethodNotAllowed)
		return
	}
	if !s.sameOriginPost(r) {
		nethttp.Error(w, "invalid origin", nethttp.StatusForbidden)
		return
	}
	username := strings.TrimSpace(strings.ToLower(r.FormValue("username")))
	password := r.FormValue("password")
	data := pageData{Title: "Admin login", Error: "Invalid username or password."}
	if username == "" || !utf8.ValidString(username) || utf8.RuneCountInString(username) > 150 ||
		strings.ContainsRune(username, '\x00') || password == "" || len(password) > security.MaxPasswordBytes {
		s.render(w, nethttp.StatusUnauthorized, "login", data)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	allowed, err := cache.AllowLogin(ctx, s.cfg.Redis, "admin:primary", remoteIP(r), username, 120, 10)
	if err != nil || !allowed {
		s.renderLoginUnavailable(w, "login", data, err == nil)
		return
	}
	admin, lookupErr := s.cfg.Store.AdminByUsername(ctx, username)
	if lookupErr != nil && !errors.Is(lookupErr, store.ErrNotFound) {
		s.renderLoginUnavailable(w, "login", data, false)
		return
	}
	passwordHash := admin.PasswordHash
	if lookupErr != nil {
		passwordHash = s.dummyPasswordHash
	}
	passwordValid := security.VerifyPasswordContext(ctx, passwordHash, password)
	if lookupErr != nil || !admin.IsActive || !passwordValid {
		_ = s.cfg.Store.Audit(r.Context(), "system", "", "admin.login", "admin", "", "failure", remoteIP(r), map[string]any{"username": username})
		s.render(w, nethttp.StatusUnauthorized, "login", data)
		return
	}
	if err := s.newSession(w, r, "admin", admin.ID, "fortimfa_admin", passwordHash); err != nil {
		nethttp.Error(w, "unable to create session", nethttp.StatusInternalServerError)
		return
	}
	_ = s.cfg.Store.TouchAdminLogin(r.Context(), admin.ID)
	_ = s.cfg.Store.Audit(r.Context(), "admin", admin.ID, "admin.login", "admin", admin.ID, "success", remoteIP(r), nil)
	nethttp.Redirect(w, r, "/admin/", nethttp.StatusSeeOther)
}
func (s *Server) adminLogout(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodPost {
		w.WriteHeader(nethttp.StatusMethodNotAllowed)
		return
	}
	cookie, cookieErr := r.Cookie("fortimfa_admin")
	if cookieErr != nil || !s.sameOriginPost(r) || !hmac.Equal([]byte(security.CSRFToken(s.hmacKey, cookie.Value)), []byte(r.FormValue("_csrf"))) {
		nethttp.Error(w, "invalid CSRF token", nethttp.StatusForbidden)
		return
	}
	_ = s.cfg.Store.DeleteSession(r.Context(), security.TokenHash(cookie.Value))
	s.clearCookie(w, "fortimfa_admin")
	nethttp.Redirect(w, r, "/admin/login", nethttp.StatusSeeOther)
}

func (s *Server) portalLogin(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method == nethttp.MethodGet {
		s.render(w, nethttp.StatusOK, "portal-login", pageData{Title: "User sign in"})
		return
	}
	if r.Method != nethttp.MethodPost {
		w.WriteHeader(nethttp.StatusMethodNotAllowed)
		return
	}
	if !s.sameOriginPost(r) {
		nethttp.Error(w, "invalid origin", nethttp.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	result := s.cfg.Auth.AuthenticatePrimary(ctx, r.FormValue("username"), r.FormValue("password"), auth.Metadata{Source: "portal", SourceIP: remoteIP(r)})
	if !result.OK {
		data := pageData{Title: "User sign in", Error: "Invalid username or password."}
		switch result.Reason {
		case "rate_limited", "rate_limit_unavailable", "policy_unavailable":
			s.renderLoginUnavailable(w, "portal-login", data, result.Reason == "rate_limited")
		default:
			s.render(w, nethttp.StatusUnauthorized, "portal-login", data)
		}
		return
	}
	if err := s.newSession(w, r, "user", result.User.ID, "fortimfa_user", ""); err != nil {
		nethttp.Error(w, "unable to create session", nethttp.StatusInternalServerError)
		return
	}
	nethttp.Redirect(w, r, "/portal/", nethttp.StatusSeeOther)
}
func (s *Server) renderLoginUnavailable(w nethttp.ResponseWriter, page string, data pageData, limited bool) {
	status := nethttp.StatusServiceUnavailable
	data.Error = "Sign-in is temporarily unavailable. Try again shortly."
	if limited {
		status = nethttp.StatusTooManyRequests
		w.Header().Set("Retry-After", "60")
		data.Error = "Too many sign-in attempts. Try again in a minute."
	}
	s.render(w, status, page, data)
}

func (s *Server) portalLogout(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodPost {
		w.WriteHeader(nethttp.StatusMethodNotAllowed)
		return
	}
	cookie, cookieErr := r.Cookie("fortimfa_user")
	if cookieErr != nil || !s.sameOriginPost(r) || !hmac.Equal([]byte(security.CSRFToken(s.hmacKey, cookie.Value)), []byte(r.FormValue("_csrf"))) {
		nethttp.Error(w, "invalid CSRF token", nethttp.StatusForbidden)
		return
	}
	_ = s.cfg.Store.DeleteSession(r.Context(), security.TokenHash(cookie.Value))
	s.clearCookie(w, "fortimfa_user")
	nethttp.Redirect(w, r, "/portal/login", nethttp.StatusSeeOther)
}

func (s *Server) sameOriginPost(r *nethttp.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return r.Header.Get("Sec-Fetch-Site") != "cross-site"
	}

	// Sandboxed desktop webviews can intentionally serialize the Origin header
	// as "null". Permit that only for a development instance whose configured
	// public address is loopback; production deployments must always present a
	// normal HTTPS origin.
	if origin == "null" {
		return s.cfg.Env == "development" && loopbackURL(s.cfg.PublicURL)
	}

	requestScheme := "http"
	if r.TLS != nil {
		requestScheme = "https"
	}
	requestOrigin, requestErr := canonicalOrigin(requestScheme + "://" + r.Host)
	actualOrigin, originErr := canonicalOrigin(origin)
	if requestErr == nil && originErr == nil && actualOrigin == requestOrigin {
		return true
	}

	publicOrigin, publicErr := canonicalOrigin(s.cfg.PublicURL)
	return originErr == nil && publicErr == nil && actualOrigin == publicOrigin
}

func canonicalOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("invalid origin")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return strings.ToLower(u.Scheme) + "://" + net.JoinHostPort(host, port), nil
}

func loopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.TrimSuffix(u.Hostname(), ".")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
