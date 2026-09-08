package observability

import (
	"fmt"
	"io"
	"sync/atomic"
)

type Metrics struct {
	AuthAttempts   atomic.Uint64
	AuthSuccess    atomic.Uint64
	AuthFailure    atomic.Uint64
	TOTPFailure    atomic.Uint64
	LDAPFailure    atomic.Uint64
	RadiusRequests atomic.Uint64
}

func (m *Metrics) WritePrometheus(w io.Writer) {
	metrics := []struct {
		name  string
		help  string
		value uint64
	}{
		{"fortimfa_auth_attempts_total", "Authentication attempts.", m.AuthAttempts.Load()},
		{"fortimfa_auth_success_total", "Successful authentication attempts.", m.AuthSuccess.Load()},
		{"fortimfa_auth_failure_total", "Failed authentication attempts.", m.AuthFailure.Load()},
		{"fortimfa_totp_failure_total", "Failed TOTP verifications.", m.TOTPFailure.Load()},
		{"fortimfa_ldap_failure_total", "LDAP authentication or connectivity failures.", m.LDAPFailure.Load()},
		{"fortimfa_radius_requests_total", "RADIUS requests handled.", m.RadiusRequests.Load()},
	}
	for _, metric := range metrics {
		_, _ = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", metric.name, metric.help, metric.name, metric.name, metric.value)
	}
}
