package auth

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Operalith/fortimfa/internal/store"
	"github.com/go-ldap/ldap/v3"
)

var errLDAPUnavailable = errors.New("LDAP controller unavailable")

func (s *Service) authenticateLDAP(ctx context.Context, source store.DirectorySource, username, password string) string {
	if !source.IsActive || password == "" || strings.ContainsRune(password, '\x00') {
		return "directory_unavailable"
	}
	conn, err := s.openDirectory(ctx, source, func(conn *ldap.Conn) error {
		entry, err := searchDirectory(conn, source, ldap.ScopeWholeSubtree, renderLDAPFilter(source.UserSearchFilter, username), []string{"1.1"})
		if err != nil {
			return err
		}
		return conn.Bind(entry.DN, password)
	})
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return "invalid_credentials"
		}
		s.metrics.LDAPFailure.Add(1)
		return "directory_unavailable"
	}
	_ = conn.Close()
	return ""
}

// VerifyADSource checks the service bind and search base before saving a directory source.
func (s *Service) VerifyADSource(ctx context.Context, source store.DirectorySource) error {
	secondary := source.SecondaryHost
	source.SecondaryHost = ""
	domain, err := s.verifyADController(ctx, source, secondary != "")
	if err != nil || secondary == "" {
		return err
	}
	source.Host = secondary
	backupDomain, err := s.verifyADController(ctx, source, true)
	if err != nil {
		return fmt.Errorf("secondary controller: %w", err)
	}
	if !bytes.Equal(domain, backupDomain) {
		return errors.New("the primary and secondary servers must serve the same AD domain")
	}
	return nil
}

func (s *Service) verifyADController(ctx context.Context, source store.DirectorySource, checkDomain bool) ([]byte, error) {
	conn, err := s.bindManagedAD(ctx, source, nil)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err := searchDirectory(conn, source, ldap.ScopeBaseObject, "(objectClass=*)", []string{"1.1"}); err != nil {
		return nil, errors.New("LDAP bind succeeded, but the base DN is missing or unreadable")
	}
	if !checkDomain {
		return nil, nil
	}
	domain, err := directoryDomain(conn, source)
	if err != nil {
		return nil, err
	}
	entry, err := searchDirectory(conn, domain, ldap.ScopeBaseObject, "(objectClass=domainDNS)", []string{"objectSid"})
	if err != nil {
		return nil, fmt.Errorf("unable to read the AD domain SID: %w", err)
	}
	sid := entry.GetEqualFoldRawAttributeValue("objectSid")
	if !validSID(sid) {
		return nil, errors.New("AD did not return a valid domain SID")
	}
	return sid, nil
}

type ADLookup struct {
	Identity string
	Username string
	Err      error
}

type ADUser struct {
	Username string `json:"username"`
	Name     string `json:"name"`
	UPN      string `json:"upn"`
}

// ListADUsers keeps the AD paging cookie on one bound connection.
func (s *Service) ListADUsers(ctx context.Context, source store.DirectorySource, query string) ([]ADUser, bool, error) {
	conn, err := s.bindManagedAD(ctx, source, nil)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()
	filter := "(&(objectCategory=person)(objectClass=user)(sAMAccountName=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2))"
	if query != "" {
		match := "*" + ldap.EscapeFilter(query) + "*"
		filter += "(|(sAMAccountName=" + match + ")(displayName=" + match + ")(userPrincipalName=" + match + "))"
	}
	paging := ldap.NewControlPaging(200)
	request := ldap.NewSearchRequest(source.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		0, 0, false, filter+")", []string{"sAMAccountName", "displayName", "userPrincipalName", "userAccountControl"}, []ldap.Control{paging})
	users := make([]ADUser, 0)
	const maxMatches = 2000
	for scanned := 0; ; {
		if ctx.Err() != nil {
			return nil, false, errors.New("LDAP search timed out; narrow the search and retry")
		}
		result, err := conn.Search(request)
		if err != nil {
			return nil, false, errors.New("unable to list AD users; check the connection or narrow the search")
		}
		for _, entry := range result.Entries {
			if scanned == maxMatches {
				return users, true, nil
			}
			scanned++
			username := strings.ToLower(entry.GetEqualFoldAttributeValue("sAMAccountName"))
			if !usableADUsername(username) || !enabledADUser(entry) {
				continue
			}
			users = append(users, ADUser{Username: username, Name: entry.GetEqualFoldAttributeValue("displayName"),
				UPN: entry.GetEqualFoldAttributeValue("userPrincipalName")})
		}
		next, ok := ldap.FindControl(result.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		if !ok || len(next.Cookie) == 0 {
			return users, false, nil
		}
		if scanned == maxMatches || len(result.Entries) == 0 {
			return users, true, nil
		}
		paging.SetCookie(next.Cookie)
	}
}

func enabledADUser(entry *ldap.Entry) bool {
	flags, err := strconv.ParseUint(entry.GetEqualFoldAttributeValue("userAccountControl"), 10, 32)
	return err == nil && flags&2 == 0
}

func usableADUsername(username string) bool {
	return username != "" && len(username) <= 150 && !strings.ContainsAny(username, "@\\/ \t\r\n\x00")
}

// LookupADUsers resolves explicit AD identities over a single service bind.
func (s *Service) LookupADUsers(ctx context.Context, source store.DirectorySource, identities []string) ([]ADLookup, error) {
	var conn *ldap.Conn
	results := make([]ADLookup, 0, len(identities))
	for _, identity := range identities {
		result := ADLookup{Identity: identity}
		switch {
		case identity == "" || len(identity) > 254 || strings.ContainsAny(identity, "\\/ \t\r\n\x00"):
			result.Err = errors.New("enter an AD username or UPN")
		case ctx.Err() != nil:
			result.Err = errors.New("LDAP lookup timed out; retry this account")
		default:
			if conn == nil {
				var err error
				conn, err = s.bindManagedAD(ctx, source, nil)
				if err != nil {
					return nil, err
				}
				defer conn.Close()
			}
			result.Username, result.Err = lookupADUser(conn, source, identity)
		}
		results = append(results, result)
	}
	return results, nil
}

func lookupADUser(conn *ldap.Conn, source store.DirectorySource, identity string) (string, error) {
	attribute := "sAMAccountName"
	if strings.Contains(identity, "@") {
		attribute = "userPrincipalName"
	}
	filter := "(&(objectClass=user)(objectCategory=person)(" + attribute + "=" + ldap.EscapeFilter(identity) + "))"
	entry, err := searchDirectory(conn, source, ldap.ScopeWholeSubtree, filter, []string{"userPrincipalName", "sAMAccountName", "userAccountControl"})
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(entry.GetEqualFoldAttributeValue(attribute), identity) {
		return "", errors.New("LDAP did not return the exact requested account")
	}
	if !enabledADUser(entry) {
		return "", errors.New("the AD account is disabled or its status is unreadable")
	}
	username := strings.ToLower(entry.GetEqualFoldAttributeValue("sAMAccountName"))
	if !usableADUsername(username) {
		return "", errors.New("the account has no usable AD short username")
	}
	runtimeEntry, err := searchDirectory(conn, source, ldap.ScopeWholeSubtree, renderLDAPFilter(source.UserSearchFilter, username), []string{"1.1"})
	if err != nil || !strings.EqualFold(entry.DN, runtimeEntry.DN) {
		return "", errors.New("the login search filter does not resolve the same AD account")
	}
	return username, nil
}

func (s *Service) bindManagedAD(ctx context.Context, source store.DirectorySource, operation func(*ldap.Conn) error) (*ldap.Conn, error) {
	if !source.IsActive || source.Type != "active_directory" ||
		(source.TLSMode != "ldaps" && source.TLSMode != "starttls") ||
		source.BindDN == "" || source.BindPasswordCiphertext == "" {
		return nil, errors.New("an active AD source with StartTLS or LDAPS and a service account is required")
	}
	return s.openDirectory(ctx, source, operation)
}

func (s *Service) openDirectory(ctx context.Context, source store.DirectorySource, operation func(*ldap.Conn) error) (*ldap.Conn, error) {
	attempt := func(source store.DirectorySource, deadline time.Time, extendSearch bool) (*ldap.Conn, error) {
		conn, err := s.bindDirectoryHost(ctx, source, deadline, extendSearch)
		if err != nil || operation == nil {
			return conn, err
		}
		if err := operation(conn); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	}
	secondary := source.SecondaryHost != "" && (source.TLSMode == "ldaps" || source.TLSMode == "starttls")
	deadline := directoryDeadline(ctx, source, secondary)
	conn, err := attempt(source, deadline, !secondary || operation == nil)
	if !secondary || err == nil || !retryableLDAPError(err) || ctx.Err() != nil {
		return conn, err
	}
	// Each TLS handshake validates the actual controller hostname.
	source.Host = source.SecondaryHost
	return attempt(source, directoryDeadline(ctx, source, false), true)
}

func retryableLDAPError(err error) bool {
	return errors.Is(err, errLDAPUnavailable) ||
		ldap.IsErrorAnyOf(err, ldap.ErrorNetwork, ldap.LDAPResultUnavailable, ldap.LDAPResultBusy, ldap.LDAPResultTimeLimitExceeded)
}

func directoryDeadline(ctx context.Context, source store.DirectorySource, reserveSecondary bool) time.Time {
	timeout := directoryConnectTimeout(source)
	now := time.Now()
	if limit, ok := ctx.Deadline(); ok {
		remaining := limit.Sub(now)
		if reserveSecondary {
			remaining /= 2
		}
		timeout = min(timeout, remaining)
	}
	return now.Add(timeout)
}

func directoryConnectTimeout(source store.DirectorySource) time.Duration {
	if source.ConnectTimeoutSeconds <= 0 {
		return 5 * time.Second
	}
	return time.Duration(source.ConnectTimeoutSeconds) * time.Second
}

func (s *Service) bindDirectoryHost(ctx context.Context, source store.DirectorySource, deadline time.Time, extendSearch bool) (*ldap.Conn, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: source.Host}
	if source.CACertificatePEM != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || !pool.AppendCertsFromPEM([]byte(source.CACertificatePEM)) {
			return nil, errors.New("unable to load the LDAP CA certificate")
		}
		tlsConfig.RootCAs = pool
	}
	dialer := &net.Dialer{Deadline: deadline}
	socket, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(source.Host, strconv.Itoa(source.Port)))
	if err != nil {
		return nil, fmt.Errorf("%w: unable to reach the server", errLDAPUnavailable)
	}
	if err := socket.SetDeadline(deadline); err != nil {
		_ = socket.Close()
		return nil, fmt.Errorf("%w: unable to set the connection deadline", errLDAPUnavailable)
	}
	if source.TLSMode == "ldaps" {
		secure := tls.Client(socket, tlsConfig)
		if err := secure.HandshakeContext(ctx); err != nil {
			_ = socket.Close()
			return nil, fmt.Errorf("%w: LDAPS handshake or certificate validation failed", errLDAPUnavailable)
		}
		socket = secure
	}
	conn := ldap.NewConn(socket, source.TLSMode == "ldaps")
	conn.Start()
	conn.SetTimeout(directoryConnectTimeout(source))
	if source.TLSMode == "starttls" {
		if err := conn.StartTLS(tlsConfig); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("%w: StartTLS handshake or certificate validation failed", errLDAPUnavailable)
		}
	}
	bindPassword := ""
	if source.BindPasswordCiphertext != "" {
		plain, err := s.cipher.Decrypt(source.BindPasswordCiphertext)
		if err != nil {
			_ = conn.Close()
			return nil, errors.New("unable to read the saved LDAP bind password")
		}
		bindPassword = string(plain)
		clear(plain)
	}
	if source.BindDN != "" {
		if err := conn.Bind(source.BindDN, bindPassword); err != nil {
			_ = conn.Close()
			if retryableLDAPError(err) {
				return nil, fmt.Errorf("%w: LDAP service bind interrupted", errLDAPUnavailable)
			}
			return nil, errors.New("LDAP service account bind failed")
		}
	}
	if limit, ok := ctx.Deadline(); extendSearch && ok && limit.After(deadline) {
		if err := socket.SetDeadline(limit); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("%w: unable to set the LDAP search deadline", errLDAPUnavailable)
		}
	}
	return conn, nil
}

func searchDirectory(conn *ldap.Conn, source store.DirectorySource, scope int, filter string, attributes []string) (*ldap.Entry, error) {
	request := ldap.NewSearchRequest(source.BaseDN, scope, ldap.NeverDerefAliases, 2, source.ConnectTimeoutSeconds, false, filter, attributes, nil)
	result, err := conn.Search(request)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return nil, errors.New("the LDAP search matched multiple entries")
		}
		if retryableLDAPError(err) {
			return nil, fmt.Errorf("%w: search interrupted", errLDAPUnavailable)
		}
		return nil, errors.New("LDAP search failed")
	}
	if len(result.Entries) != 1 {
		return nil, fmt.Errorf("the LDAP search matched %d entries; expected one", len(result.Entries))
	}
	return result.Entries[0], nil
}

func renderLDAPFilter(template, username string) string {
	if template == "" {
		template = "(sAMAccountName={username})"
	}
	return strings.ReplaceAll(template, "{username}", ldap.EscapeFilter(username))
}
