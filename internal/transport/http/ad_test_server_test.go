package http_test

import (
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

const testADBase = "DC=example,DC=test"
const testADBind = "bind@example.test"
const testADPassword = "test-directory-bind-password"
const testADUserPassword = "test-directory-user-password"
const testADITSID = "\x01\x01\x00\x00\x00\x00\x00\x05\x20\x10\x00\x00"
const testADStaffSID = "\x01\x01\x00\x00\x00\x00\x00\x05\x21\x10\x00\x00"

func testADServer(t *testing.T, usernames []string) (int, string, *atomic.Int32) {
	t.Helper()
	certServer := httptest.NewTLSServer(nil)
	cert := certServer.TLS.Certificates[0]
	certServer.Close()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var binds atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveTestAD(conn, usernames, &binds)
		}
	}()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	return listener.Addr().(*net.TCPAddr).Port, string(ca), &binds
}

func serveTestAD(conn net.Conn, usernames []string, binds *atomic.Int32) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	for {
		packet, err := ber.ReadPacket(conn)
		if err != nil {
			return
		}
		id := packet.Children[0]
		request := packet.Children[1]
		switch request.Tag {
		case ldap.ApplicationBindRequest:
			result := ldap.LDAPResultInvalidCredentials
			if request.Children[1].Data.String() == testADBind && request.Children[2].Data.String() == testADPassword {
				result = ldap.LDAPResultSuccess
				binds.Add(1)
			} else if request.Children[2].Data.String() == testADUserPassword {
				for _, username := range usernames {
					if request.Children[1].Data.String() == "CN="+username+","+testADBase {
						result = ldap.LDAPResultSuccess
					}
				}
			}
			if !writeTestAD(conn, id, ldap.ApplicationBindResponse, testADStatus(result)...) {
				return
			}
		case ldap.ApplicationSearchRequest:
			filter, err := ldap.DecompileFilter(request.Children[6])
			if err != nil {
				return
			}
			var controls *ber.Packet
			base := request.Children[0].Data.String()
			if request.Children[1].Value == int64(ldap.ScopeBaseObject) {
				attributes := testADAttributes(nil)
				if base == "" {
					attributes = testADAttributes(map[string]string{"defaultNamingContext": testADBase})
				} else if base == "CN="+usernames[0]+","+testADBase {
					attributes.AppendChild(testADAttribute("tokenGroups", testADITSID, testADStaffSID))
				} else if base == "CN="+usernames[1]+","+testADBase || base == "CN="+usernames[5]+","+testADBase {
					attributes = testADAttributes(map[string]string{"tokenGroups": testADStaffSID})
				} else if base == "CN="+usernames[3]+","+testADBase {
					attributes = testADAttributes(map[string]string{"tokenGroups": testADITSID})
				} else if base == "CN="+usernames[4]+","+testADBase {
					attributes = testADAttributes(map[string]string{"tokenGroups": testADStaffSID})
				} else if strings.HasPrefix(base, "CN=load-") {
					attributes = testADAttributes(map[string]string{"tokenGroups": testADStaffSID})
				}
				if !writeTestAD(conn, id, ldap.ApplicationSearchResultEntry, testADString(base), attributes) {
					return
				}
			} else if strings.Contains(filter, "(objectCategory=group)") {
				if strings.Contains(filter, "memberOf:1.2.840.113556.1.4.1941:=CN=Sample-Group-52,") {
					if !writeTestAD(conn, id, ldap.ApplicationSearchResultDone, testADStatus(ldap.LDAPResultInsufficientAccessRights)...) {
						return
					}
					continue
				}
				groups := []struct{ name, sid string }{{"Pilot-IT", testADITSID}, {"Pilot-Staff", testADStaffSID}}
				for i := 1; i <= 52; i++ {
					groups = append(groups, struct{ name, sid string }{
						fmt.Sprintf("Sample-Group-%02d", i), string([]byte{1, 1, 0, 0, 0, 0, 0, 5, byte(i), 0x44, 0, 0}),
					})
				}
				matches := groups[:0]
				for _, group := range groups {
					if strings.Contains(filter, "memberOf:1.2.840.113556.1.4.1941:=") &&
						(!strings.Contains(filter, "CN=Pilot-IT,") || group.name != "Sample-Group-03") {
						continue
					}
					if strings.Contains(filter, "(objectSid=") && !strings.Contains(filter, "(objectSid="+ldap.EscapeFilter(group.sid)+")") {
						continue
					}
					if strings.Contains(filter, "(|") && !strings.Contains(filter, "(sAMAccountName=*"+group.name+"*)") {
						continue
					}
					matches = append(matches, group)
				}
				if len(packet.Children) == 3 {
					control, err := ldap.DecodeControl(packet.Children[2].Children[0])
					if err != nil {
						return
					}
					offset, _ := strconv.Atoi(string(control.(*ldap.ControlPaging).Cookie))
					end := min(offset+20, len(matches))
					page := ldap.NewControlPaging(uint32(len(matches)))
					if end < len(matches) {
						page.SetCookie([]byte(strconv.Itoa(end)))
					}
					controls = ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
					controls.AppendChild(page.Encode())
					matches = matches[offset:end]
				}
				for _, group := range matches {
					attributes := testADAttributes(map[string]string{"sAMAccountName": group.name, "objectSid": group.sid})
					if !writeTestAD(conn, id, ldap.ApplicationSearchResultEntry, testADString("CN="+group.name+","+testADBase), attributes) {
						return
					}
				}
			} else if len(packet.Children) == 3 {
				control, err := ldap.DecodeControl(packet.Children[2].Children[0])
				if err != nil {
					return
				}
				offset, _ := strconv.Atoi(string(control.(*ldap.ControlPaging).Cookie))
				var matches []string
				switch {
				case strings.Contains(filter, "memberOf:1.2.840.113556.1.4.1941:=CN=Pilot-IT,"):
					matches = []string{usernames[0], usernames[2], usernames[4]}
					if strings.Contains(filter, "(primaryGroupID=17411)") {
						matches = append(matches, usernames[3])
					}
				case strings.Contains(filter, "memberOf:1.2.840.113556.1.4.1941:=CN=Pilot-Staff,"):
					matches = []string{usernames[0], usernames[1], usernames[5]}
				default:
					for _, username := range usernames {
						if !strings.Contains(filter, "(|") || strings.Contains(filter, "(sAMAccountName=*"+username+"*)") {
							matches = append(matches, username)
						}
					}
				}
				if offset < len(matches) && !sendTestADUser(conn, id, matches[offset]) {
					return
				}
				page := ldap.NewControlPaging(uint32(len(matches)))
				if offset+1 < len(matches) {
					page.SetCookie([]byte(strconv.Itoa(offset + 1)))
				}
				controls = ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
				controls.AppendChild(page.Encode())
			} else {
				for _, username := range usernames {
					upn := username + "@example.test"
					if strings.Contains(filter, "(sAMAccountName="+username+")") || strings.Contains(filter, "(userPrincipalName="+upn+")") {
						if !sendTestADUser(conn, id, username) {
							return
						}
					}
				}
			}
			if !writeTestADResponse(conn, id, ldap.ApplicationSearchResultDone, controls, testADStatus(ldap.LDAPResultSuccess)...) {
				return
			}
		default:
			return
		}
	}
}

func sendTestADUser(conn net.Conn, id *ber.Packet, username string) bool {
	flags := "512"
	if strings.HasSuffix(username, "-disabled") {
		flags = "514"
	}
	attributes := testADAttributes(map[string]string{
		"displayName": username, "sAMAccountName": username,
		"userPrincipalName": username + "@example.test", "userAccountControl": flags,
	})
	return writeTestAD(conn, id, ldap.ApplicationSearchResultEntry, testADString("CN="+username+","+testADBase), attributes)
}

func writeTestAD(conn net.Conn, id *ber.Packet, tag ber.Tag, fields ...*ber.Packet) bool {
	return writeTestADResponse(conn, id, tag, nil, fields...)
}

func writeTestADResponse(conn net.Conn, id *ber.Packet, tag ber.Tag, controls *ber.Packet, fields ...*ber.Packet) bool {
	packet := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	packet.AppendChild(id)
	response := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	for _, field := range fields {
		response.AppendChild(field)
	}
	packet.AppendChild(response)
	if controls != nil {
		packet.AppendChild(controls)
	}
	_, err := conn.Write(packet.Bytes())
	return err == nil
}

func testADStatus(code int) []*ber.Packet {
	return []*ber.Packet{
		ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), ""),
		testADString(""), testADString(""),
	}
}

func testADString(value string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, value, "")
}

func testADAttributes(values map[string]string) *ber.Packet {
	attributes := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	for name, value := range values {
		attributes.AppendChild(testADAttribute(name, value))
	}
	return attributes
}

func testADAttribute(name string, values ...string) *ber.Packet {
	attribute := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	attribute.AppendChild(testADString(name))
	set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
	for _, value := range values {
		set.AppendChild(testADString(value))
	}
	attribute.AppendChild(set)
	return attribute
}
