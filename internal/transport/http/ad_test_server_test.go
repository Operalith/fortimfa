package http_test

import (
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http/httptest"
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
			if request.Children[1].Value == int64(ldap.ScopeBaseObject) {
				if !writeTestAD(conn, id, ldap.ApplicationSearchResultEntry, testADString(testADBase), testADAttributes(nil)) {
					return
				}
			} else {
				for _, username := range usernames {
					upn := username + "@example.test"
					if strings.Contains(filter, "(sAMAccountName="+username+")") || strings.Contains(filter, "(userPrincipalName="+upn+")") {
						attributes := testADAttributes(map[string]string{
							"sAMAccountName": username, "userPrincipalName": upn, "userAccountControl": "512",
						})
						if !writeTestAD(conn, id, ldap.ApplicationSearchResultEntry, testADString("CN="+username+","+testADBase), attributes) {
							return
						}
					}
				}
			}
			if !writeTestAD(conn, id, ldap.ApplicationSearchResultDone, testADStatus(ldap.LDAPResultSuccess)...) {
				return
			}
		default:
			return
		}
	}
}

func writeTestAD(conn net.Conn, id *ber.Packet, tag ber.Tag, fields ...*ber.Packet) bool {
	packet := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	packet.AppendChild(id)
	response := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	for _, field := range fields {
		response.AppendChild(field)
	}
	packet.AppendChild(response)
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
