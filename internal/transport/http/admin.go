package http

import (
	"errors"
	nethttp "net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Operalith/fortimfa/internal/security"
	"github.com/Operalith/fortimfa/internal/store"
	"github.com/google/uuid"
)

func (s *Server) adminRoutes(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method == nethttp.MethodPost && (!s.validCSRF(r) || !s.sameOriginPost(r)) {
		nethttp.Error(w, "invalid CSRF token", nethttp.StatusForbidden)
		return
	}
	if !allowedAdminRoute(r, actorFrom(r).Role) {
		nethttp.Error(w, "permission denied", nethttp.StatusForbidden)
		return
	}
	switch r.URL.Path {
	case "/admin/":
		s.adminDashboard(w, r)
	case "/admin/account":
		s.adminAccount(w, r)
	case "/admin/accounts":
		s.adminAccounts(w, r)
	case "/admin/users":
		s.adminUsers(w, r)
	case "/admin/users/ad":
		s.adminADUsers(w, r)
	case "/admin/users/create":
		s.adminCreateUser(w, r)
	case "/admin/users/register-ad":
		s.adminRegisterADUser(w, r)
	case "/admin/users/action":
		s.adminUserAction(w, r)
	case "/admin/directory":
		s.adminDirectory(w, r)
	case groupMappingsPath:
		s.adminDirectoryGroups(w, r)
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
	section, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/admin/"), "/")
	return pageData{Title: title, Section: section, Actor: actorFrom(r), CSRF: s.csrf(r), Config: s.cfg}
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
	data.RadiusPolicy, err = s.cfg.Store.RadiusPolicy(r.Context(), s.cfg.Radius)
	if err != nil {
		nethttp.Error(w, "RADIUS settings unavailable", nethttp.StatusServiceUnavailable)
		return
	}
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
		mappings, err := s.cfg.Store.ListADGroupMappingSummaries(r.Context())
		if err != nil {
			nethttp.Error(w, "Group mappings unavailable.", nethttp.StatusServiceUnavailable)
			return
		}
		data.MappedADGroups = mappings
	}
	data.Registration = registration
	data.Error = registration.Error
	if r.Method == nethttp.MethodGet && r.URL.Query().Get("deleted") == "1" {
		data.Notice = "User deleted."
	}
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
	hash, err := security.HashPasswordContext(r.Context(), r.FormValue("password"))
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
	if action == "delete" {
		if uuid.Validate(id) != nil {
			nethttp.NotFound(w, r)
			return
		}
		err := s.cfg.Store.DeleteUser(r.Context(), id, deletionActor(r))
		s.finishDeletion(w, r, err, "/admin/users", "user")
		return
	}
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

func deletionActor(r *nethttp.Request) store.AdminAction {
	return store.AdminAction{ActorID: actorFrom(r).ID, IP: remoteIP(r)}
}

func (s *Server) finishDeletion(w nethttp.ResponseWriter, r *nethttp.Request, err error, path, label string) {
	switch {
	case err == nil:
		nethttp.Redirect(w, r, path+"?deleted=1", nethttp.StatusSeeOther)
	case errors.Is(err, store.ErrNotFound):
		nethttp.NotFound(w, r)
	case errors.Is(err, store.ErrDirectoryChanged), errors.Is(err, store.ErrRadiusClientChanged):
		nethttp.Error(w, "This "+label+" changed. Reload the page before deleting it.", nethttp.StatusConflict)
	case errors.Is(err, store.ErrDeleteOwnAdmin):
		nethttp.Error(w, "You cannot delete the administrator account you are signed in with.", nethttp.StatusConflict)
	case errors.Is(err, store.ErrDeleteAdminActor):
		nethttp.Error(w, "An active super administrator is required.", nethttp.StatusForbidden)
	default:
		s.cfg.Logger.Error("admin deletion failed", "target_type", label, "error", err.Error())
		nethttp.Error(w, "Unable to delete the "+label+".", nethttp.StatusInternalServerError)
	}
}

const auditPageSize = 50

type auditNavigation struct {
	Number   int64
	Previous string
	Next     string
}

func auditPageNumber(raw string) int64 {
	number, err := strconv.ParseInt(raw, 10, 32)
	if err != nil || number < 1 {
		return 1
	}
	return number
}

func auditPageLinks(key, anchor string, authPage, auditPage int64, extra bool) auditNavigation {
	values := url.Values{
		"auth_page": {strconv.FormatInt(authPage, 10)}, "audit_page": {strconv.FormatInt(auditPage, 10)},
	}
	number := auditPageNumber(values.Get(key))
	result := auditNavigation{Number: number}
	link := func(page int64) string {
		values.Set(key, strconv.FormatInt(page, 10))
		return "/admin/audit?" + values.Encode() + "#" + anchor
	}
	if number > 1 {
		result.Previous = link(number - 1)
	}
	if extra {
		result.Next = link(number + 1)
	}
	return result
}

func (s *Server) adminAudit(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodGet && r.Method != nethttp.MethodPost {
		w.WriteHeader(nethttp.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	data := s.basePage(r, "Audit logs")
	status := nethttp.StatusOK
	if r.Method == nethttp.MethodPost {
		name := strings.TrimSpace(r.FormValue("time_zone"))
		_, err := time.LoadLocation(name)
		if err != nil || len(name) == 0 || len(name) > 128 || name == "Local" {
			status = nethttp.StatusBadRequest
			data.Error = "Enter an IANA time zone such as Asia/Tehran or UTC."
		} else {
			actor := store.AdminAction{ActorID: data.Actor.ID, IP: remoteIP(r)}
			if err := s.cfg.Store.SetLogTimeZone(r.Context(), name, actor); err != nil {
				nethttp.Error(w, "Unable to save the log time zone.", nethttp.StatusServiceUnavailable)
				return
			}
			nethttp.Redirect(w, r, "/admin/audit?time_zone_saved=1", nethttp.StatusSeeOther)
			return
		}
	}
	if r.URL.Query().Get("time_zone_saved") == "1" && status == nethttp.StatusOK {
		data.Notice = "Log time zone saved."
	}
	location, err := s.cfg.Store.LogLocation(r.Context())
	if err != nil {
		nethttp.Error(w, "Log time zone unavailable.", nethttp.StatusServiceUnavailable)
		return
	}
	data.LogLocation = location
	authPage := auditPageNumber(r.URL.Query().Get("auth_page"))
	auditPage := auditPageNumber(r.URL.Query().Get("audit_page"))
	audit, err := s.cfg.Store.ListAudit(r.Context(), auditPageSize+1, (auditPage-1)*auditPageSize)
	if err != nil {
		nethttp.Error(w, "audit unavailable", nethttp.StatusInternalServerError)
		return
	}
	authEvents, err := s.cfg.Store.ListAuthEvents(r.Context(), "", auditPageSize+1, (authPage-1)*auditPageSize)
	if err != nil {
		nethttp.Error(w, "events unavailable", nethttp.StatusInternalServerError)
		return
	}
	data.AuthNavigation = auditPageLinks("auth_page", "authentication-events", authPage, auditPage, len(authEvents) > auditPageSize)
	data.AuditNavigation = auditPageLinks("audit_page", "administrative-events", authPage, auditPage, len(audit) > auditPageSize)
	data.AuthEvents = authEvents[:min(len(authEvents), auditPageSize)]
	data.AuditEvents = audit[:min(len(audit), auditPageSize)]
	s.render(w, status, "audit", data)
}
