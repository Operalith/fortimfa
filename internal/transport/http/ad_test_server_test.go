package http_test

import (
	"crypto/tls"
	"encoding/pem"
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
			if request.Children[1].Value == int64(ldap.ScopeBaseObject) {
				if !writeTestAD(conn, id, ldap.ApplicationSearchResultEntry, testADString(testADBase), testADAttributes(nil)) {
					return
				}
			} else if len(packet.Children) == 3 {
				control, err := ldap.DecodeControl(packet.Children[2].Children[0])
				if err != nil {
					return
				}
				offset, _ := strconv.Atoi(string(control.(*ldap.ControlPaging).Cookie))
				var matches []string
				for _, username := range usernames {
					if !strings.Contains(filter, "(|") || strings.Contains(filter, "(sAMAccountName=*"+username+"*)") {
						matches = append(matches, username)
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
		attribute := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		attribute.AppendChild(testADString(name))
		set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
		set.AppendChild(testADString(value))
		attribute.AppendChild(set)
		attributes.AppendChild(attribute)
	}
	return attributes
}
