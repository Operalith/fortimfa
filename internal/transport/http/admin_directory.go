package http

import (
	"crypto/x509"
	"errors"
	"net"
	nethttp "net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Operalith/fortimfa/internal/store"
	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

func (s *Server) adminDirectory(w nethttp.ResponseWriter, r *nethttp.Request) {
	if actorFrom(r).Role != "super_admin" {
		nethttp.Error(w, "super administrator required", nethttp.StatusForbidden)
		return
	}
	id := r.URL.Query().Get("id")
	if r.Method == nethttp.MethodPost {
		id = r.FormValue("id")
	} else if r.Method != nethttp.MethodGet {
		w.WriteHeader(nethttp.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()
	current := store.DirectorySource{Type: "active_directory", Port: 389, TLSMode: "starttls", ConnectTimeoutSeconds: 5, IsActive: true}
	if id != "" {
		if uuid.Validate(id) != nil {
			nethttp.NotFound(w, r)
			return
		}
		source, err := s.cfg.Store.DirectorySourceByID(ctx, id)
		if errors.Is(err, store.ErrNotFound) || (err == nil && source.Type != "active_directory") {
			nethttp.NotFound(w, r)
			return
		}
		if err != nil {
			nethttp.Error(w, "LDAP settings unavailable", nethttp.StatusInternalServerError)
			return
		}
		current = source
	}
	source := current
	render := func(status int, problem string) {
		sources, err := s.cfg.Store.ListADSources(ctx)
		if err != nil {
			nethttp.Error(w, "LDAP settings unavailable", nethttp.StatusInternalServerError)
			return
		}
		data := s.basePage(r, "LDAP / Active Directory")
		data.DirectorySources = sources
		data.Directory = source
		data.Directory.BindPasswordCiphertext = ""
		data.Error = problem
		s.render(w, status, "directory", data)
	}
	if r.Method == nethttp.MethodGet {
		render(nethttp.StatusOK, "")
		return
	}
	if id != "" && r.FormValue("version") != strconv.FormatInt(current.UpdatedAt.UnixMicro(), 10) {
		render(nethttp.StatusConflict, "LDAP settings changed. Review the current values before saving.")
		return
	}
	if err := readDirectoryForm(r, &source); err != nil {
		render(nethttp.StatusBadRequest, err.Error())
		return
	}
	password := r.FormValue("bind_password")
	if len(password) > 8192 || strings.ContainsRune(password, '\x00') {
		render(nethttp.StatusBadRequest, "Invalid bind password.")
		return
	}
	if password == "" {
		if current.BindPasswordCiphertext == "" || !strings.EqualFold(source.Host, current.Host) ||
			source.Port != current.Port || source.TLSMode != current.TLSMode || source.BindDN != current.BindDN ||
			source.CACertificatePEM != strings.TrimSpace(current.CACertificatePEM) {
			render(nethttp.StatusBadRequest, "Enter the bind password for a new source or when changing its endpoint, bind account, or trusted CA.")
			return
		}
	} else {
		encrypted, err := s.cfg.Cipher.Encrypt([]byte(password))
		if err != nil {
			nethttp.Error(w, "unable to encrypt bind password", nethttp.StatusInternalServerError)
			return
		}
		source.BindPasswordCiphertext = encrypted
	}

	testSource := source
	testSource.IsActive = true
	if err := s.cfg.Auth.VerifyADSource(ctx, testSource); err != nil {
		render(nethttp.StatusBadRequest, err.Error())
		return
	}
	var err error
	action := "directory.update"
	if id == "" {
		action = "directory.create"
		id, err = s.cfg.Store.CreateLDAPSource(ctx, source)
	} else {
		err = s.cfg.Store.UpdateLDAPSource(ctx, source)
	}
	if err != nil {
		var dbErr *pgconn.PgError
		switch {
		case errors.Is(err, store.ErrDirectoryChanged):
			nethttp.Error(w, "LDAP settings changed. Reload the page before retrying.", nethttp.StatusConflict)
		case errors.As(err, &dbErr) && dbErr.ConstraintName == "ux_directory_sources_name":
			render(nethttp.StatusConflict, "An LDAP source already uses that name.")
		default:
			nethttp.Error(w, "unable to save LDAP settings", nethttp.StatusInternalServerError)
		}
		return
	}
	a := actorFrom(r)
	_ = s.cfg.Store.Audit(ctx, "admin", a.ID, action, "directory_source", id, "success", remoteIP(r), nil)
	nethttp.Redirect(w, r, "/admin/directory?id="+url.QueryEscape(id), nethttp.StatusSeeOther)
}

var ldapHostname = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9.-]*$")

func readDirectoryForm(r *nethttp.Request, source *store.DirectorySource) error {
	source.Name = strings.TrimSpace(r.FormValue("name"))
	source.Host = strings.TrimSpace(r.FormValue("host"))
	source.BaseDN = strings.TrimSpace(r.FormValue("base_dn"))
	source.BindDN = strings.TrimSpace(r.FormValue("bind_dn"))
	source.TLSMode = r.FormValue("tls_mode")
	certificate := strings.TrimSpace(r.FormValue("ca_certificate_pem"))
	port := strings.TrimSpace(r.FormValue("port"))
	source.Port, _ = strconv.Atoi(port)
	if len(certificate) > 65536 || strings.Contains(certificate, "PRIVATE KEY") ||
		(certificate != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(certificate))) {
		return errors.New("enter only valid public CA certificates in PEM format")
	}
	source.CACertificatePEM = certificate
	if source.Name == "" || len(source.Name) > 100 || strings.ContainsAny(source.Name, "\r\n\x00") {
		return errors.New("enter an LDAP source name of at most 100 bytes")
	}
	if source.Host == "" || len(source.Host) > 255 || (net.ParseIP(source.Host) == nil && !ldapHostname.MatchString(source.Host)) {
		return errors.New("enter the LDAP hostname or IP address without a scheme or port")
	}
	if source.TLSMode != "starttls" && source.TLSMode != "ldaps" {
		return errors.New("select StartTLS or LDAPS")
	}
	if port == "" {
		source.Port = 389
		if source.TLSMode == "ldaps" {
			source.Port = 636
		}
	}
	if source.Port < 1 || source.Port > 65535 {
		return errors.New("enter a valid LDAP TCP port")
	}
	if dn, err := ldap.ParseDN(source.BaseDN); len(source.BaseDN) > 2048 || err != nil || len(dn.RDNs) == 0 {
		return errors.New("enter a valid LDAP base DN")
	}
	if source.BindDN == "" || len(source.BindDN) > 2048 || strings.ContainsAny(source.BindDN, "\r\n\x00") {
		return errors.New("enter the service account DN or UPN")
	}
	return nil
}

func (s *Server) adminRegisterADUser(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodPost {
		w.WriteHeader(nethttp.StatusMethodNotAllowed)
		return
	}
	a := actorFrom(r)
	if a.Role != "super_admin" {
		nethttp.Error(w, "super administrator required", nethttp.StatusForbidden)
		return
	}
	ctx := r.Context()
	id := r.FormValue("source_id")
	identity := strings.TrimSpace(r.FormValue("identity"))
	if uuid.Validate(id) != nil || identity == "" || len(identity) > 254 || strings.ContainsAny(identity, "\\/ \t\r\n\x00") {
		s.renderUsers(w, r, nethttp.StatusBadRequest, "Select a directory and enter one AD username or UPN.")
		return
	}
	source, err := s.cfg.Store.DirectorySourceByID(ctx, id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && (source.Type != "active_directory" || !source.IsActive)) {
		s.renderUsers(w, r, nethttp.StatusBadRequest, "Select an active AD directory.")
		return
	}
	if err != nil {
		nethttp.Error(w, "LDAP settings unavailable", nethttp.StatusInternalServerError)
		return
	}
	username, err := s.cfg.Auth.LookupADUser(ctx, source, identity)
	if err != nil {
		s.renderUsers(w, r, nethttp.StatusBadRequest, err.Error())
		return
	}
	userID, err := s.cfg.Store.RegisterLDAPUser(ctx, source, username)
	if errors.Is(err, store.ErrUsernameTaken) || errors.Is(err, store.ErrDirectoryChanged) {
		s.renderUsers(w, r, nethttp.StatusConflict, err.Error())
		return
	}
	if err != nil {
		nethttp.Error(w, "unable to register the directory user", nethttp.StatusInternalServerError)
		return
	}
	_ = s.cfg.Store.Audit(ctx, "admin", a.ID, "user.register_ad", "user", userID, "success", remoteIP(r), nil)
	nethttp.Redirect(w, r, "/admin/users?q="+url.QueryEscape(username), nethttp.StatusSeeOther)
}
