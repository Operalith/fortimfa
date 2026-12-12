package http

import (
	"errors"
	nethttp "net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Operalith/fortimfa/internal/security"
	"github.com/Operalith/fortimfa/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

func allowedAdminRoute(r *nethttp.Request, role string) bool {
	if role == "super_admin" {
		return true
	}
	switch r.URL.Path {
	case "/admin/", "/admin/account":
		return true
	case "/admin/users":
		return (role == "helpdesk" || role == "viewer") && r.Method == nethttp.MethodGet
	case "/admin/users/action":
		action := r.FormValue("action")
		return role == "helpdesk" && r.Method == nethttp.MethodPost && (action == "unlock" || action == "reset_mfa")
	case "/admin/audit":
		return role == "auditor" && r.Method == nethttp.MethodGet
	default:
		return false
	}
}

func (s *Server) adminAccount(w nethttp.ResponseWriter, r *nethttp.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	data := s.basePage(r, "My account")
	if r.Method == nethttp.MethodGet {
		s.render(w, nethttp.StatusOK, "admin-account", data)
		return
	}
	if r.Method != nethttp.MethodPost {
		w.WriteHeader(nethttp.StatusMethodNotAllowed)
		return
	}
	render := func(status int, problem string) {
		data.Error = problem
		s.render(w, status, "admin-account", data)
	}
	ctx := r.Context()
	current, password := r.FormValue("current_password"), r.FormValue("password")
	if password != r.FormValue("confirm_password") {
		render(nethttp.StatusBadRequest, "The new passwords do not match.")
		return
	}
	if err := security.ValidatePassword(password); err != nil {
		render(nethttp.StatusBadRequest, err.Error())
		return
	}
	if current == password {
		render(nethttp.StatusBadRequest, "Choose a different password.")
		return
	}

	pipe := s.cfg.Redis.TxPipeline()
	key := "fortimfa:admin-password-change:" + data.Actor.ID
	count := pipe.Incr(ctx, key)
	pipe.ExpireNX(ctx, key, time.Minute)
	if _, err := pipe.Exec(ctx); err != nil {
		render(nethttp.StatusServiceUnavailable, "Password changes are temporarily unavailable.")
		return
	}
	if count.Val() > 5 {
		w.Header().Set("Retry-After", "60")
		render(nethttp.StatusTooManyRequests, "Too many attempts. Try again in a minute.")
		return
	}
	admin, err := s.cfg.Store.AdminByID(ctx, data.Actor.ID)
	if err != nil || !admin.IsActive {
		render(nethttp.StatusServiceUnavailable, "Account unavailable.")
		return
	}
	if !security.VerifyPasswordContext(ctx, admin.PasswordHash, current) {
		_ = s.cfg.Store.Audit(ctx, "admin", admin.ID, "admin.password_change", "admin", admin.ID, "failure", remoteIP(r), nil)
		render(nethttp.StatusForbidden, "The current password is incorrect.")
		return
	}
	hash, err := security.HashPasswordContext(ctx, password)
	if err != nil {
		render(nethttp.StatusInternalServerError, "Unable to update the password.")
		return
	}
	if err := s.cfg.Store.ChangeAdminPassword(ctx, admin.ID, admin.PasswordHash, hash); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			render(nethttp.StatusConflict, "The account changed. Sign in again before retrying.")
		} else {
			render(nethttp.StatusInternalServerError, "Unable to update the password.")
		}
		return
	}
	_ = s.cfg.Store.Audit(ctx, "admin", admin.ID, "admin.password_change", "admin", admin.ID, "success", remoteIP(r), nil)
	s.clearCookie(w, "fortimfa_admin")
	nethttp.Redirect(w, r, "/admin/login?password_changed=1", nethttp.StatusSeeOther)
}

func (s *Server) adminAccounts(w nethttp.ResponseWriter, r *nethttp.Request) {
	post := r.Method == nethttp.MethodPost
	if !post && r.Method != nethttp.MethodGet {
		w.WriteHeader(nethttp.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	ctx := r.Context()
	data := s.basePage(r, "Admin accounts")
	if post && r.FormValue("action") == "delete" {
		id := r.FormValue("id")
		if uuid.Validate(id) != nil {
			nethttp.NotFound(w, r)
			return
		}
		err := s.cfg.Store.DeleteAdmin(ctx, id, deletionActor(r))
		s.finishDeletion(w, r, err, "/admin/accounts", "admin account")
		return
	}
	data.AddAdmin = post || r.URL.Query().Get("add") == "1"
	data.NewAdmin.Role = "viewer"
	render := func(status int, problem string) {
		admins, err := s.cfg.Store.ListAdmins(ctx)
		if err != nil {
			nethttp.Error(w, "Admin accounts unavailable.", nethttp.StatusInternalServerError)
			return
		}
		data.AdminAccounts = admins
		data.Error = problem
		if !post && r.URL.Query().Get("created") == "1" {
			data.Notice = "Admin account created."
		}
		if !post && r.URL.Query().Get("deleted") == "1" {
			data.Notice = "Admin account deleted."
		}
		s.render(w, status, "admin-accounts", data)
	}
	if !post {
		render(nethttp.StatusOK, "")
		return
	}
	username := strings.ToLower(strings.TrimSpace(r.FormValue("username")))
	fullName := strings.TrimSpace(r.FormValue("full_name"))
	role := r.FormValue("role")
	data.NewAdmin.Username, data.NewAdmin.FullName, data.NewAdmin.Role = username, fullName, role
	if username == "" || utf8.RuneCountInString(username) > 150 || strings.ContainsAny(username, " \t\r\n\x00") ||
		utf8.RuneCountInString(fullName) > 150 || strings.ContainsAny(fullName, "\r\n\x00") {
		render(nethttp.StatusBadRequest, "Enter a valid username and full name of up to 150 characters.")
		return
	}
	switch role {
	case "super_admin", "helpdesk", "auditor", "viewer":
	default:
		render(nethttp.StatusBadRequest, "Select a valid role.")
		return
	}
	password := r.FormValue("password")
	if err := security.ValidatePassword(password); err != nil {
		render(nethttp.StatusBadRequest, err.Error())
		return
	}
	hash, err := security.HashPasswordContext(ctx, password)
	if err != nil {
		render(nethttp.StatusInternalServerError, "Unable to create the account.")
		return
	}
	admin, err := s.cfg.Store.CreateAdminWithRole(ctx, username, hash, fullName, role)
	if err != nil {
		var dbErr *pgconn.PgError
		if errors.As(err, &dbErr) && dbErr.ConstraintName == "ux_admin_users_username" {
			render(nethttp.StatusConflict, "An admin account already uses this username.")
		} else {
			render(nethttp.StatusInternalServerError, "Unable to create the account.")
		}
		return
	}
	_ = s.cfg.Store.Audit(ctx, "admin", data.Actor.ID, "admin.create", "admin", admin.ID, "success", remoteIP(r),
		map[string]any{"username": admin.Username, "role": admin.Role})
	nethttp.Redirect(w, r, "/admin/accounts?created=1", nethttp.StatusSeeOther)
}
