package http

import (
	"net"
	nethttp "net/http"
	"strings"

	"github.com/Operalith/fortimfa/internal/security"
)

func (s *Server) adminRoutes(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method == nethttp.MethodPost && (!s.validCSRF(r) || !s.sameOriginPost(r)) {
		nethttp.Error(w, "invalid CSRF token", nethttp.StatusForbidden)
		return
	}
	switch r.URL.Path {
	case "/admin/":
		s.adminDashboard(w, r)
	case "/admin/users":
		s.adminUsers(w, r)
	case "/admin/users/create":
		s.adminCreateUser(w, r)
	case "/admin/users/register-ad":
		s.adminRegisterADUser(w, r)
	case "/admin/users/action":
		s.adminUserAction(w, r)
	case "/admin/directory":
		s.adminDirectory(w, r)
	case "/admin/radius":
		s.adminRadius(w, r)
	case "/admin/audit":
		s.adminAudit(w, r)
	case "/admin/authentication":
		s.adminAuthentication(w, r)
	default:
		nethttp.NotFound(w, r)
	}
}

func (s *Server) basePage(r *nethttp.Request, title string) pageData {
	return pageData{Title: title, Actor: actorFrom(r), CSRF: s.csrf(r), Config: s.cfg}
}
func (s *Server) adminDashboard(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodGet {
		w.WriteHeader(nethttp.StatusMethodNotAllowed)
		return
	}
	data := s.basePage(r, "Dashboard")
	d, err := s.cfg.Store.Dashboard(r.Context())
	if err != nil {
		nethttp.Error(w, "dashboard unavailable", 500)
		return
	}
	data.Dashboard = d
	s.render(w, 200, "dashboard", data)
}
func (s *Server) adminUsers(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodGet {
		w.WriteHeader(405)
		return
	}
	s.renderUsers(w, r, nethttp.StatusOK, adRegistration{})
}

func (s *Server) renderUsers(w nethttp.ResponseWriter, r *nethttp.Request, status int, registration adRegistration) {
	data := s.basePage(r, "Users")
	data.Query = strings.TrimSpace(r.URL.Query().Get("q"))
	users, err := s.cfg.Store.ListUsers(r.Context(), data.Query, 200)
	if err != nil {
		nethttp.Error(w, "users unavailable", 500)
		return
	}
	data.Users = users
	if data.Actor.Role == "super_admin" {
		sources, err := s.cfg.Store.ListADSources(r.Context())
		if err != nil {
			nethttp.Error(w, "LDAP settings unavailable", nethttp.StatusInternalServerError)
			return
		}
		for _, source := range sources {
			if source.IsActive && (source.TLSMode == "ldaps" || source.TLSMode == "starttls") {
				data.DirectorySources = append(data.DirectorySources, source)
			}
		}
	}
	data.Registration = registration
	data.Error = registration.Error
	s.render(w, status, "users", data)
}
func (s *Server) adminCreateUser(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodPost {
		w.WriteHeader(405)
		return
	}
	username := strings.TrimSpace(strings.ToLower(r.FormValue("username")))
	if username == "" || strings.ContainsAny(username, " \t\r\n,:") {
		nethttp.Error(w, "invalid username", 400)
		return
	}
	hash, err := security.HashPassword(r.FormValue("password"))
	if err != nil {
		nethttp.Error(w, err.Error(), 400)
		return
	}
	user, err := s.cfg.Store.CreateLocalUser(r.Context(), username, strings.TrimSpace(r.FormValue("display_name")), hash)
	if err != nil {
		nethttp.Error(w, "unable to create user", 400)
		return
	}
	a := actorFrom(r)
	_ = s.cfg.Store.Audit(r.Context(), "admin", a.ID, "user.create", "user", user.ID, "success", remoteIP(r), map[string]any{"username": username})
	nethttp.Redirect(w, r, "/admin/users", 303)
}
func (s *Server) adminUserAction(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodPost {
		w.WriteHeader(405)
		return
	}
	id := r.FormValue("id")
	action := r.FormValue("action")
	result := "success"
	var err error
	switch action {
	case "disable":
		err = s.cfg.Store.SetUserStatus(r.Context(), id, "disabled")
	case "enable":
		err = s.cfg.Store.SetUserStatus(r.Context(), id, "active")
	case "unlock":
		err = s.cfg.Store.UnlockUser(r.Context(), id)
	case "reset_mfa":
		err = s.cfg.Store.ResetMFA(r.Context(), id)
	default:
		nethttp.Error(w, "invalid action", 400)
		return
	}
	if err != nil {
		result = "failure"
	}
	a := actorFrom(r)
	_ = s.cfg.Store.Audit(r.Context(), "admin", a.ID, "user."+action, "user", id, result, remoteIP(r), nil)
	if err != nil {
		nethttp.Error(w, "action failed", 400)
		return
	}
	nethttp.Redirect(w, r, "/admin/users", 303)
}
func (s *Server) adminRadius(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method == nethttp.MethodPost {
		ip := strings.TrimSpace(r.FormValue("ip_address"))
		if net.ParseIP(ip) == nil {
			nethttp.Error(w, "invalid IP address", 400)
			return
		}
		secret := r.FormValue("shared_secret")
		if len(secret) < 16 {
			nethttp.Error(w, "shared secret must be at least 16 characters", 400)
			return
		}
		encrypted, err := s.cfg.Cipher.Encrypt([]byte(secret))
		if err != nil {
			nethttp.Error(w, "encryption failed", 500)
			return
		}
		client, err := s.cfg.Store.CreateRadiusClient(r.Context(), strings.TrimSpace(r.FormValue("name")), ip, strings.TrimSpace(r.FormValue("description")), encrypted)
		if err != nil {
			nethttp.Error(w, "unable to save RADIUS client", 400)
			return
		}
		a := actorFrom(r)
		_ = s.cfg.Store.Audit(r.Context(), "admin", a.ID, "radius_client.create", "radius_client", client.ID, "success", remoteIP(r), map[string]any{"ip": ip})
		nethttp.Redirect(w, r, "/admin/radius", 303)
		return
	}
	if r.Method != nethttp.MethodGet {
		w.WriteHeader(405)
		return
	}
	data := s.basePage(r, "RADIUS / FortiGate")
	clients, err := s.cfg.Store.ListRadiusClients(r.Context())
	if err != nil {
		nethttp.Error(w, "RADIUS clients unavailable", 500)
		return
	}
	for i := range clients {
		clients[i].SharedSecretCiphertext = ""
	}
	data.RadiusClients = clients
	s.render(w, 200, "radius", data)
}
func (s *Server) adminAudit(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodGet {
		w.WriteHeader(405)
		return
	}
	data := s.basePage(r, "Audit logs")
	audit, err := s.cfg.Store.ListAudit(r.Context(), 200)
	if err != nil {
		nethttp.Error(w, "audit unavailable", 500)
		return
	}
	authEvents, err := s.cfg.Store.ListAuthEvents(r.Context(), "", 200)
	if err != nil {
		nethttp.Error(w, "events unavailable", 500)
		return
	}
	data.AuditEvents = audit
	data.AuthEvents = authEvents
	s.render(w, 200, "audit", data)
}
func (s *Server) adminAuthentication(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodGet {
		w.WriteHeader(405)
		return
	}
	data := s.basePage(r, "Authentication")
	s.render(w, 200, "authentication", data)
}
