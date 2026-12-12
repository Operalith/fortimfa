package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Operalith/fortimfa/internal/store"
	"github.com/go-ldap/ldap/v3"
)

const adSecurityGroups = "(&(objectCategory=group)(groupType:1.2.840.113556.1.4.803:=2147483648)"
const adGroupSearchLimit = 2000

type ADGroup struct {
	ID   string
	Name string
	DN   string
}

func validSID(sid []byte) bool {
	return len(sid) >= 8 && sid[0] == 1 && sid[1] > 0 && sid[1] <= 15 && len(sid) == 8+4*int(sid[1])
}

func directoryDomain(conn *ldap.Conn, source store.DirectorySource) (store.DirectorySource, error) {
	source.BaseDN = ""
	root, err := searchDirectory(conn, source, ldap.ScopeBaseObject, "(objectClass=*)", []string{"defaultNamingContext"})
	if err != nil {
		return source, errors.New("unable to read the AD domain search base")
	}
	source.BaseDN = root.GetEqualFoldAttributeValue("defaultNamingContext")
	if dn, err := ldap.ParseDN(source.BaseDN); err != nil || len(dn.RDNs) == 0 {
		return source, errors.New("AD did not return a valid domain search base")
	}
	return source, nil
}

func (s *Service) ListADGroups(ctx context.Context, source store.DirectorySource, query string) ([]ADGroup, bool, error) {
	conn, err := s.bindManagedAD(ctx, source, nil)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()
	domain, err := directoryDomain(conn, source)
	if err != nil {
		return nil, false, err
	}
	filter := adSecurityGroups
	if query != "" {
		match := "*" + ldap.EscapeFilter(query) + "*"
		filter += "(|(sAMAccountName=" + match + ")(cn=" + match + "))"
	}
	paging := ldap.NewControlPaging(200)
	request := ldap.NewSearchRequest(domain.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		0, 0, false, filter+")", []string{"sAMAccountName", "objectSid"}, []ldap.Control{paging})
	var groups []ADGroup
	var truncated bool
readPages:
	for scanned := 0; ; {
		if ctx.Err() != nil {
			return nil, false, errors.New("AD group search timed out; narrow the search and retry")
		}
		result, err := conn.Search(request)
		if err != nil {
			return nil, false, errors.New("unable to list AD security groups")
		}
		for _, entry := range result.Entries {
			if scanned == adGroupSearchLimit {
				truncated = true
				break readPages
			}
			scanned++
			sid := entry.GetEqualFoldRawAttributeValue("objectSid")
			name := entry.GetEqualFoldAttributeValue("sAMAccountName")
			if validSID(sid) && name != "" {
				groups = append(groups, ADGroup{ID: base64.RawURLEncoding.EncodeToString(sid), Name: name, DN: entry.DN})
			}
		}
		next, paged := ldap.FindControl(result.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		if !paged || len(next.Cookie) == 0 {
			break
		}
		if scanned == adGroupSearchLimit || len(result.Entries) == 0 {
			truncated = true
			break
		}
		paging.SetCookie(next.Cookie)
	}
	slices.SortFunc(groups, func(a, b ADGroup) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return groups, truncated, nil
}

// ADGroupSIDs reads AD's effective security group membership for an enabled user.
func (s *Service) ADGroupSIDs(ctx context.Context, source store.DirectorySource, username string) (map[string]bool, error) {
	var groups map[string]bool
	conn, err := s.bindManagedAD(ctx, source, func(conn *ldap.Conn) error {
		entry, err := searchDirectory(conn, source, ldap.ScopeWholeSubtree,
			renderLDAPFilter(source.UserSearchFilter, username), []string{"sAMAccountName", "userAccountControl"})
		if err != nil {
			return fmt.Errorf("unable to verify the AD account for group lookup: %w", err)
		}
		if !enabledADUser(entry) || !strings.EqualFold(entry.GetEqualFoldAttributeValue("sAMAccountName"), username) {
			return errors.New("unable to verify the AD account for group lookup")
		}
		groups, err = adUserGroupSIDs(conn, source, entry.DN)
		return err
	})
	if err != nil {
		return nil, err
	}
	_ = conn.Close()
	return groups, nil
}

func adUserGroupSIDs(conn *ldap.Conn, source store.DirectorySource, userDN string) (map[string]bool, error) {
	// tokenGroups is a computed base-object attribute that includes nested and primary groups.
	source.BaseDN = userDN
	account, err := searchDirectory(conn, source, ldap.ScopeBaseObject, "(objectClass=user)", []string{"tokenGroups"})
	if err != nil {
		return nil, fmt.Errorf("unable to read effective AD security group membership: %w", err)
	}
	groups := make(map[string]bool)
	for _, sid := range account.GetEqualFoldRawAttributeValues("tokenGroups") {
		if !validSID(sid) {
			return nil, errors.New("AD returned an invalid group SID")
		}
		groups[string(sid)] = true
	}
	if len(groups) == 0 {
		return nil, errors.New("AD did not return tokenGroups; verify service account access and the global catalog")
	}
	return groups, nil
}

func (s *Service) radiusGroups(ctx context.Context, user store.User) ([]string, error) {
	if user.SourceID == nil || user.SourceType != "active_directory" {
		return nil, nil
	}
	mappings, err := s.store.ADGroupMappings(ctx, *user.SourceID)
	if err != nil || len(mappings) == 0 {
		return nil, err
	}
	source, err := s.store.DirectorySourceByID(ctx, *user.SourceID)
	if err != nil {
		return nil, err
	}
	membership, err := s.ADGroupSIDs(ctx, source, user.Username)
	if err != nil {
		return nil, err
	}
	var groups []string
	for _, mapping := range mappings {
		if membership[string(mapping.ADGroupSID)] && !slices.Contains(groups, mapping.RADIUSGroup) {
			groups = append(groups, mapping.RADIUSGroup)
		}
	}
	return groups, nil
}
