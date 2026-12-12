package http

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	nethttp "net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Operalith/fortimfa/internal/auth"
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
	if r.Method == nethttp.MethodGet {
		data.DirectoryDialog = id != "" || r.URL.Query().Get("add") == "1"
		if r.URL.Query().Get("deleted") == "1" {
			data.Notice = "LDAP source deleted."
		}
	} else {
		data.DirectoryDialog = r.FormValue("action") != "test"
	}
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
	if r.FormValue("action") == "delete" {
		if current.ID == "" {
			nethttp.NotFound(w, r)
			return
		}
		err := store.ErrDirectoryChanged
		if r.FormValue("version") == strconv.FormatInt(current.UpdatedAt.UnixMicro(), 10) {
			err = s.cfg.Store.DeleteLDAPSource(ctx, current, deletionActor(r))
		}
		if errors.Is(err, store.ErrDirectoryHasUsers) {
			data.DirectoryDialog = false
			render(nethttp.StatusConflict, "This LDAP source still has registered users. Remove their FortiMFA accounts before deleting the source.")
			return
		}
		s.finishDeletion(w, r, err, "/admin/directory", "LDAP source")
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
		if current.SecondaryHost != "" {
			data.Notice = "Primary and secondary connections verified for " + current.Name + ". Both controllers serve the same AD domain."
		}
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
			(source.SecondaryHost != "" && !strings.EqualFold(source.SecondaryHost, current.SecondaryHost)) ||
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
			current, reloadErr := s.cfg.Store.DirectorySourceByID(ctx, id)
			if reloadErr != nil {
				nethttp.Error(w, "LDAP settings changed. Reopen the source before retrying.", nethttp.StatusConflict)
				return
			}
			source = current
			render(nethttp.StatusConflict, "LDAP settings changed. Review the current values before saving.")
		case errors.As(err, &dbErr) && dbErr.ConstraintName == "ux_directory_sources_name":
			render(nethttp.StatusConflict, "An LDAP source already uses that name.")
		default:
			nethttp.Error(w, "unable to save LDAP settings", nethttp.StatusInternalServerError)
		}
		return
	}
	a := actorFrom(r)
	_ = s.cfg.Store.Audit(ctx, "admin", a.ID, action, "directory_source", id, "success", remoteIP(r), nil)
	nethttp.Redirect(w, r, "/admin/directory", nethttp.StatusSeeOther)
}

var ldapHostname = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9.-]*$")

func readDirectoryForm(r *nethttp.Request, source *store.DirectorySource) error {
	source.Name = strings.TrimSpace(r.FormValue("name"))
	source.Host = strings.TrimSpace(r.FormValue("host"))
	source.SecondaryHost = strings.TrimSpace(r.FormValue("secondary_host"))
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
	if !validLDAPHost(source.Host) {
		return errors.New("enter the LDAP hostname or IP address without a scheme or port")
	}
	if source.SecondaryHost != "" && (!validLDAPHost(source.SecondaryHost) ||
		strings.EqualFold(strings.TrimSuffix(source.Host, "."), strings.TrimSuffix(source.SecondaryHost, "."))) {
		return errors.New("enter a different LDAP hostname or IP address for the secondary controller")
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

func validLDAPHost(host string) bool {
	return len(host) <= 255 && (net.ParseIP(host) != nil || ldapHostname.MatchString(host))
}

const maxADBatch = 100

type adRegistration struct {
	Error      string
	Registered int
	Results    []adRegistrationResult
}

type adRegistrationResult struct {
	Identity string `json:"identity"`
	Username string `json:"username"`
	Status   string `json:"status"`
	Detail   string `json:"detail"`
}

func writeADJSON(w nethttp.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func (s *Server) adminADUsers(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.Method != nethttp.MethodGet {
		w.WriteHeader(nethttp.StatusMethodNotAllowed)
		return
	}
	if actorFrom(r).Role != "super_admin" {
		nethttp.Error(w, "super administrator required", nethttp.StatusForbidden)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Vary", "Accept")
	if r.Header.Get("Accept") != "application/json" {
		sources, err := s.cfg.Store.ListADSources(r.Context())
		if err != nil {
			nethttp.Error(w, "LDAP settings unavailable", nethttp.StatusInternalServerError)
			return
		}
		data := s.basePage(r, "Register AD users")
		for _, source := range sources {
			if source.IsActive && (source.TLSMode == "ldaps" || source.TLSMode == "starttls") {
				data.DirectorySources = append(data.DirectorySources, source)
			}
		}
		s.render(w, nethttp.StatusOK, "ad-user-picker", data)
		return
	}
	fail := func(status int, problem string) {
		writeADJSON(w, status, map[string]string{"error": problem})
	}
	id := r.URL.Query().Get("source_id")
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if uuid.Validate(id) != nil || len(query) > 254 || strings.ContainsRune(query, '\x00') {
		fail(nethttp.StatusBadRequest, "Select a directory and enter a search of up to 254 bytes.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	source, err := s.cfg.Store.DirectorySourceByID(ctx, id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && (source.Type != "active_directory" || !source.IsActive)) {
		fail(nethttp.StatusBadRequest, "Select an active AD directory.")
		return
	}
	if err != nil {
		fail(nethttp.StatusInternalServerError, "LDAP settings unavailable.")
		return
	}
	users, truncated, err := s.cfg.Auth.ListADUsers(ctx, source, query)
	if err != nil {
		fail(nethttp.StatusBadGateway, err.Error())
		return
	}
	slices.SortFunc(users, func(a, b auth.ADUser) int { return strings.Compare(a.Username, b.Username) })
	names := make([]string, 0, len(users))
	for _, user := range users {
		names = append(names, user.Username)
	}
	taken, err := s.cfg.Store.TakenUsernames(ctx, names)
	if err != nil {
		fail(nethttp.StatusInternalServerError, "Unable to check registered usernames.")
		return
	}
	writeADJSON(w, nethttp.StatusOK, map[string]any{"users": users, "taken": taken, "truncated": truncated})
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
	sourceID := r.FormValue("source_id")
	input := strings.TrimSpace(r.FormValue("identity"))
	asJSON := r.Header.Get("Accept") == "application/json"
	var report adRegistration
	render := func(status int, problem string) {
		if asJSON {
			writeADJSON(w, status, map[string]any{"results": report.Results, "error": problem})
			return
		}
		report.Error = problem
		s.renderUsers(w, r, status, report)
	}
	if len(input) > maxADBatch*260 {
		render(nethttp.StatusBadRequest, "The user list is too large. Paste up to 100 AD usernames or UPNs.")
		return
	}
	var identities []string
	for line := range strings.SplitSeq(input, "\n") {
		if identity := strings.TrimSpace(line); identity != "" {
			identities = append(identities, identity)
			if len(identities) > maxADBatch {
				render(nethttp.StatusBadRequest, "Paste up to 100 AD usernames or UPNs per submission, one per line.")
				return
			}
		}
	}
	if uuid.Validate(sourceID) != nil || len(identities) == 0 {
		render(nethttp.StatusBadRequest, "Select a directory and enter AD usernames or UPNs, one per line.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 16*time.Second)
	defer cancel()
	source, err := s.cfg.Store.DirectorySourceByID(ctx, sourceID)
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
	if len(report.Results) == 1 && !asJSON {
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
