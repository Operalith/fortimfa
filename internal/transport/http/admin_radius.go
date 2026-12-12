package http

import (
	"errors"
	"net"
	nethttp "net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Operalith/fortimfa/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

func (s *Server) adminRadius(w nethttp.ResponseWriter, r *nethttp.Request) {
	post := r.Method == nethttp.MethodPost
	if !post && r.Method != nethttp.MethodGet {
		w.WriteHeader(nethttp.StatusMethodNotAllowed)
		return
	}
	id := r.URL.Query().Get("id")
	if post {
		id = r.FormValue("id")
	}
	w.Header().Set("Cache-Control", "private, no-store")
	ctx := r.Context()
	data := s.basePage(r, "RADIUS / FortiGate")
	data.RadiusDialog = post || id != "" || r.URL.Query().Get("add") == "1"
	if data.RadiusDialog && data.Actor.Role != "super_admin" {
		nethttp.Error(w, "super administrator required", nethttp.StatusForbidden)
		return
	}
	var client store.RadiusClient
	if id != "" {
		if uuid.Validate(id) != nil {
			nethttp.NotFound(w, r)
			return
		}
		var err error
		client, err = s.cfg.Store.RadiusClientByID(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			nethttp.NotFound(w, r)
			return
		}
		if err != nil {
			nethttp.Error(w, "RADIUS client unavailable", nethttp.StatusInternalServerError)
			return
		}
	}
	render := func(status int, problem string) {
		clients, err := s.cfg.Store.ListRadiusClients(ctx)
		if err != nil {
			nethttp.Error(w, "RADIUS clients unavailable", nethttp.StatusInternalServerError)
			return
		}
		data.RadiusClient = client
		data.RadiusClients = clients
		data.Error = problem
		s.render(w, status, "radius", data)
	}
	if !post {
		if r.URL.Query().Get("deleted") == "1" {
			data.Notice = "RADIUS client deleted."
		}
		render(nethttp.StatusOK, "")
		return
	}
	if r.FormValue("action") == "delete" {
		if client.ID == "" {
			nethttp.NotFound(w, r)
			return
		}
		err := store.ErrRadiusClientChanged
		if r.FormValue("version") == strconv.FormatInt(client.UpdatedAt.UnixMicro(), 10) {
			err = s.cfg.Store.DeleteRadiusClient(ctx, client, deletionActor(r))
		}
		s.finishDeletion(w, r, err, "/admin/radius", "RADIUS client")
		return
	}
	if id != "" && r.FormValue("version") != strconv.FormatInt(client.UpdatedAt.UnixMicro(), 10) {
		render(nethttp.StatusConflict, "This client changed. Review the current settings before saving.")
		return
	}
	client.Name = strings.TrimSpace(r.FormValue("name"))
	client.IPAddress = strings.TrimSpace(r.FormValue("ip_address"))
	client.Description = strings.TrimSpace(r.FormValue("description"))
	secret := r.FormValue("shared_secret")
	ip := net.ParseIP(client.IPAddress)
	switch {
	case client.Name == "" || utf8.RuneCountInString(client.Name) > 150 || strings.ContainsAny(client.Name, "\r\n\x00"):
		render(nethttp.StatusBadRequest, "Enter a client name of 1 to 150 characters.")
		return
	case ip == nil:
		render(nethttp.StatusBadRequest, "Enter one valid IPv4 or IPv6 source address.")
		return
	case (id == "" || secret != "") && (len(secret) < 16 || len(secret) > 4096 || strings.ContainsRune(secret, '\x00')):
		render(nethttp.StatusBadRequest, "Enter a shared secret of 16 to 4096 bytes.")
		return
	case strings.ContainsRune(client.Description, '\x00'):
		render(nethttp.StatusBadRequest, "Enter a valid description.")
		return
	}

	client.IPAddress = ip.String()
	var encrypted string
	if secret != "" {
		var err error
		encrypted, err = s.cfg.Cipher.Encrypt([]byte(secret))
		if err != nil {
			nethttp.Error(w, "unable to encrypt shared secret", nethttp.StatusInternalServerError)
			return
		}
	}
	action := "radius_client.update"
	var err error
	if id == "" {
		action = "radius_client.create"
		var created store.RadiusClient
		created, err = s.cfg.Store.CreateRadiusClient(ctx, client.Name, client.IPAddress, client.Description, encrypted)
		id = created.ID
	} else {
		err = s.cfg.Store.UpdateRadiusClient(ctx, client, encrypted)
	}
	if err != nil {
		var dbErr *pgconn.PgError
		switch {
		case errors.Is(err, store.ErrRadiusClientChanged):
			current, reloadErr := s.cfg.Store.RadiusClientByID(ctx, id)
			if reloadErr != nil {
				nethttp.Error(w, "This client changed. Reopen the client before retrying.", nethttp.StatusConflict)
				return
			}
			client = current
			render(nethttp.StatusConflict, "This client changed. Review the current settings before saving.")
		case errors.As(err, &dbErr) && dbErr.ConstraintName == "ux_radius_clients_name":
			render(nethttp.StatusConflict, "A RADIUS client already uses this name.")
		case errors.As(err, &dbErr) && dbErr.ConstraintName == "ux_radius_clients_ip_address":
			render(nethttp.StatusConflict, "A RADIUS client already uses this source address.")
		default:
			nethttp.Error(w, "unable to save RADIUS client", nethttp.StatusInternalServerError)
		}
		return
	}
	_ = s.cfg.Store.Audit(ctx, "admin", data.Actor.ID, action, "radius_client", id, "success", remoteIP(r), map[string]any{"ip": client.IPAddress})
	nethttp.Redirect(w, r, "/admin/radius", nethttp.StatusSeeOther)
}
