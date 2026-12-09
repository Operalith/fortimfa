package http

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	nethttp "net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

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
	data := s.basePage(r, "LDAP / Active Directory")
	render := func(status int, problem string) {
		sources, err := s.cfg.Store.ListADSources(ctx)
		if err != nil {
			nethttp.Error(w, "LDAP settings unavailable", nethttp.StatusInternalServerError)
			return
		}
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
	if r.FormValue("action") == "test" {
		if current.ID == "" {
			render(nethttp.StatusBadRequest, "Select a saved LDAP source to test.")
			return
		}
		testSource := current
		testSource.IsActive = true
		if err := s.cfg.Auth.VerifyADSource(ctx, testSource); err != nil {
			render(nethttp.StatusBadRequest, "Connection test failed for "+current.Name+": "+err.Error())
			return
		}
		data.Notice = "Connection verified for " + current.Name + ". TLS, the bind account and base DN are working."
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

const maxADBatch = 100

type adRegistration struct {
	SourceID   string
	Input      string
	Error      string
	Registered int
	Results    []adRegistrationResult
}

type adRegistrationResult struct {
	Identity string
	Username string
	Status   string
	Detail   string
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
	report := adRegistration{SourceID: r.FormValue("source_id"), Input: strings.TrimSpace(r.FormValue("identity"))}
	render := func(status int, problem string) {
		report.Error = problem
		s.renderUsers(w, r, status, report)
	}
	if len(report.Input) > maxADBatch*260 {
		report.Input = ""
		render(nethttp.StatusBadRequest, "The user list is too large. Paste up to 100 AD usernames or UPNs.")
		return
	}
	var identities []string
	for line := range strings.SplitSeq(report.Input, "\n") {
		if identity := strings.TrimSpace(line); identity != "" {
			identities = append(identities, identity)
			if len(identities) > maxADBatch {
				render(nethttp.StatusBadRequest, "Paste up to 100 AD usernames or UPNs per submission, one per line.")
				return
			}
		}
	}
	if uuid.Validate(report.SourceID) != nil || len(identities) == 0 {
		render(nethttp.StatusBadRequest, "Select a directory and enter AD usernames or UPNs, one per line.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 16*time.Second)
	defer cancel()
	source, err := s.cfg.Store.DirectorySourceByID(ctx, report.SourceID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && (source.Type != "active_directory" || !source.IsActive)) {
		render(nethttp.StatusBadRequest, "Select an active AD directory.")
		return
	}
	if err != nil {
		nethttp.Error(w, "LDAP settings unavailable", nethttp.StatusInternalServerError)
		return
	}
	lookupCtx, cancelLookup := context.WithTimeout(ctx, 10*time.Second)
	resolved, err := s.cfg.Auth.LookupADUsers(lookupCtx, source, identities)
	cancelLookup()
	if err != nil {
		render(nethttp.StatusBadRequest, err.Error())
		return
	}
	for _, account := range resolved {
		result := adRegistrationResult{Identity: account.Identity, Username: account.Username, Status: "Failed"}
		if account.Err != nil {
			result.Detail = account.Err.Error()
		} else {
			userID, err := s.cfg.Store.RegisterLDAPUser(ctx, source, account.Username)
			switch {
			case err == nil:
				report.Registered++
				result.Status = "Registered"
				_ = s.cfg.Store.Audit(ctx, "admin", a.ID, "user.register_ad", "user", userID, "success", remoteIP(r), nil)
			case errors.Is(err, store.ErrUsernameTaken):
				result.Status = "Skipped"
				result.Detail = err.Error()
			case errors.Is(err, store.ErrDirectoryChanged):
				result.Detail = err.Error()
			default:
				result.Detail = "unable to register the directory user; retry this account"
			}
		}
		report.Results = append(report.Results, result)
	}
	if len(report.Results) == 1 {
		result := report.Results[0]
		switch result.Status {
		case "Registered":
			nethttp.Redirect(w, r, "/admin/users?q="+url.QueryEscape(result.Username), nethttp.StatusSeeOther)
		case "Skipped":
			render(nethttp.StatusConflict, "")
		default:
			render(nethttp.StatusBadRequest, "")
		}
		return
	}
	render(nethttp.StatusOK, "")
}
