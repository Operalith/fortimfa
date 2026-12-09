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
	conn, err := s.bindManagedAD(ctx, source)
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

// ResolveADGroup verifies that the submitted SID names a security group in this AD domain.
func (s *Service) ResolveADGroup(ctx context.Context, source store.DirectorySource, id string) (store.ADGroupMapping, error) {
	if len(id) > base64.RawURLEncoding.EncodedLen(68) {
		return store.ADGroupMapping{}, errors.New("select an AD security group")
	}
	sid, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil || !validSID(sid) {
		return store.ADGroupMapping{}, errors.New("select an AD security group")
	}
	conn, err := s.bindManagedAD(ctx, source)
	if err != nil {
		return store.ADGroupMapping{}, err
	}
	defer conn.Close()
	domain, err := directoryDomain(conn, source)
	if err != nil {
		return store.ADGroupMapping{}, err
	}
	var binarySID strings.Builder
	for _, b := range sid {
		fmt.Fprintf(&binarySID, "\\%02x", b)
	}
	entry, err := searchDirectory(conn, domain, ldap.ScopeWholeSubtree,
		adSecurityGroups+"(objectSid="+binarySID.String()+"))", []string{"sAMAccountName", "objectSid"})
	if err != nil || string(entry.GetEqualFoldRawAttributeValue("objectSid")) != string(sid) {
		return store.ADGroupMapping{}, errors.New("the selected AD security group could not be verified")
	}
	name := entry.GetEqualFoldAttributeValue("sAMAccountName")
	if name == "" {
		return store.ADGroupMapping{}, errors.New("the selected AD group has no readable name")
	}
	return store.ADGroupMapping{ADGroupSID: sid, ADGroupName: name}, nil
}

// ADGroupSIDs reads AD's effective security group membership for an enabled user.
func (s *Service) ADGroupSIDs(ctx context.Context, source store.DirectorySource, username string) (map[string]bool, error) {
	conn, err := s.bindManagedAD(ctx, source)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	entry, err := searchDirectory(conn, source, ldap.ScopeWholeSubtree,
		renderLDAPFilter(source.UserSearchFilter, username), []string{"sAMAccountName", "userAccountControl"})
	if err != nil || !enabledADUser(entry) || !strings.EqualFold(entry.GetEqualFoldAttributeValue("sAMAccountName"), username) {
		return nil, errors.New("unable to verify the AD account for group lookup")
	}
	// tokenGroups is a computed base-object attribute that includes nested and primary groups.
	source.BaseDN = entry.DN
	account, err := searchDirectory(conn, source, ldap.ScopeBaseObject, "(objectClass=user)", []string{"tokenGroups"})
	if err != nil {
		return nil, errors.New("unable to read effective AD security group membership")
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
