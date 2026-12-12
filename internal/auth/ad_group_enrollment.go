package auth

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Operalith/fortimfa/internal/store"
	"github.com/go-ldap/ldap/v3"
)

const adNestedMembership = "(memberOf:1.2.840.113556.1.4.1941:="

// ADGroupEnrollment returns the enabled, usable members of the selected security group.
func (s *Service) ADGroupEnrollment(ctx context.Context, source store.DirectorySource, id string) (store.ADGroupMapping, []string, error) {
	var mapping store.ADGroupMapping
	if len(id) > base64.RawURLEncoding.EncodedLen(68) {
		return mapping, nil, errors.New("select an AD security group")
	}
	sid, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil || !validSID(sid) {
		return mapping, nil, errors.New("select an AD security group")
	}
	conn, err := s.bindManagedAD(ctx, source, nil)
	if err != nil {
		return mapping, nil, err
	}
	defer conn.Close()
	domain, err := directoryDomain(conn, source)
	if err != nil {
		return mapping, nil, err
	}
	var binarySID strings.Builder
	for _, b := range sid {
		fmt.Fprintf(&binarySID, "\\%02x", b)
	}
	entry, err := searchDirectory(conn, domain, ldap.ScopeWholeSubtree,
		adSecurityGroups+"(objectSid="+binarySID.String()+"))", []string{"sAMAccountName", "objectSid"})
	if err != nil || string(entry.GetEqualFoldRawAttributeValue("objectSid")) != string(sid) {
		return mapping, nil, errors.New("the selected AD security group could not be verified")
	}
	name := entry.GetEqualFoldAttributeValue("sAMAccountName")
	if name == "" {
		return mapping, nil, errors.New("the selected AD group has no readable name")
	}
	mapping = store.ADGroupMapping{ADGroupSID: sid, ADGroupName: name}
	users, err := groupEnrollmentUsers(ctx, conn, source, domain, entry.DN, sid)
	return mapping, users, err
}

func groupEnrollmentUsers(ctx context.Context, conn *ldap.Conn, source, domain store.DirectorySource, groupDN string, groupSID []byte) ([]string, error) {
	membership := adNestedMembership + ldap.EscapeFilter(groupDN) + ")"
	// AD omits primary group links from memberOf. Include RIDs for the selected group and its nested groups.
	rids := []uint32{binary.LittleEndian.Uint32(groupSID[len(groupSID)-4:])}
	nested, err := conn.SearchWithPaging(ldap.NewSearchRequest(domain.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		0, 0, false, adSecurityGroups+membership+")", []string{"objectSid"}, nil), 200)
	if err != nil {
		return nil, errors.New("unable to read nested AD groups")
	}
	for _, entry := range nested.Entries {
		sid := entry.GetEqualFoldRawAttributeValue("objectSid")
		if !validSID(sid) {
			return nil, errors.New("AD returned an unreadable nested group SID")
		}
		rids = append(rids, binary.LittleEndian.Uint32(sid[len(sid)-4:]))
	}
	slices.Sort(rids)
	var filter strings.Builder
	filter.WriteString("(&(objectCategory=person)(objectClass=user)(sAMAccountName=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(|")
	filter.WriteString(membership)
	for _, rid := range slices.Compact(rids) {
		filter.WriteString("(primaryGroupID=")
		filter.WriteString(strconv.FormatUint(uint64(rid), 10))
		filter.WriteByte(')')
	}
	filter.WriteString("))")
	candidates, err := conn.SearchWithPaging(ldap.NewSearchRequest(source.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		0, 0, false, filter.String(), []string{"sAMAccountName", "userAccountControl"}, nil), 200)
	if err != nil {
		return nil, errors.New("unable to list enabled AD group members")
	}
	names := make([]string, 0, len(candidates.Entries))
	for _, account := range candidates.Entries {
		if ctx.Err() != nil {
			return nil, errors.New("AD group member lookup timed out; retry the registration")
		}
		username := strings.ToLower(account.GetEqualFoldAttributeValue("sAMAccountName"))
		if !usableADUsername(username) || !enabledADUser(account) {
			continue
		}
		// Check the same effective security groups used for RADIUS authorization before enrolling anyone.
		effective, err := adUserGroupSIDs(conn, source, account.DN)
		if err != nil {
			return nil, err
		}
		if !effective[string(groupSID)] {
			continue
		}
		if source.UserSearchFilter != "" {
			entry, err := searchDirectory(conn, source, ldap.ScopeWholeSubtree, renderLDAPFilter(source.UserSearchFilter, username), []string{"1.1"})
			if err != nil || !strings.EqualFold(entry.DN, account.DN) {
				return nil, errors.New("the login search filter could not verify an enabled group member")
			}
		}
		names = append(names, username)
	}
	return names, nil
}
