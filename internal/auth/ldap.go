package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/Operalith/fortimfa/internal/store"
)

func (s *Service) authenticateLDAP(ctx context.Context, source store.DirectorySource, username, password string) bool {
	if !source.IsActive || password == "" || strings.ContainsRune(password, '\x00') {
		return false
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: source.Host}
	if source.CACertificatePEM != "" {
		pool, err := x509.SystemCertPool()
		if err != nil {
			return false
		}
		if !pool.AppendCertsFromPEM([]byte(source.CACertificatePEM)) {
			return false
		}
		tlsConfig.RootCAs = pool
	}
	timeout := time.Duration(source.ConnectTimeoutSeconds) * time.Second
	dialer := &net.Dialer{Timeout: timeout}
	scheme := "ldap"
	if source.TLSMode == "ldaps" {
		scheme = "ldaps"
	}
	conn, err := ldap.DialURL(fmt.Sprintf("%s://%s:%d", scheme, source.Host, source.Port),
		ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(tlsConfig))
	if err != nil {
		s.metrics.LDAPFailure.Add(1)
		return false
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetTimeout(time.Until(deadline))
	} else {
		conn.SetTimeout(timeout)
	}
	if source.TLSMode == "starttls" {
		if err := conn.StartTLS(tlsConfig); err != nil {
			s.metrics.LDAPFailure.Add(1)
			return false
		}
	}
	bindPassword := ""
	if source.BindPasswordCiphertext != "" {
		plain, err := s.cipher.Decrypt(source.BindPasswordCiphertext)
		if err != nil {
			s.metrics.LDAPFailure.Add(1)
			return false
		}
		bindPassword = string(plain)
	}
	if source.BindDN != "" {
		if err := conn.Bind(source.BindDN, bindPassword); err != nil {
			s.metrics.LDAPFailure.Add(1)
			return false
		}
	}
	filter := renderLDAPFilter(source.UserSearchFilter, username)
	request := ldap.NewSearchRequest(source.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(timeout.Seconds()), false, filter, []string{"dn"}, nil)
	result, err := conn.Search(request)
	if err != nil || len(result.Entries) != 1 {
		s.metrics.LDAPFailure.Add(1)
		return false
	}
	if err := conn.Bind(result.Entries[0].DN, password); err != nil {
		return false
	}
	return true
}

func renderLDAPFilter(template, username string) string {
	if template == "" {
		template = "(sAMAccountName={username})"
	}
	return strings.ReplaceAll(template, "{username}", ldap.EscapeFilter(username))
}
