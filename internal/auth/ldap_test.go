package auth

import "testing"

func TestLDAPFilterEscapesUntrustedUsername(t *testing.T) {
	filter := renderLDAPFilter("(&(objectClass=user)(sAMAccountName={username}))", `*)(|(admin=*))`)
	expected := `(&(objectClass=user)(sAMAccountName=\2a\29\28|\28admin=\2a\29\29))`
	if filter != expected {
		t.Fatalf("filter injection was not escaped\nwant: %s\n got: %s", expected, filter)
	}
}

func TestLDAPFilterDefault(t *testing.T) {
	if got := renderLDAPFilter("", "alice"); got != "(sAMAccountName=alice)" {
		t.Fatalf("unexpected default filter: %s", got)
	}
}
