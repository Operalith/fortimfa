package http

import (
	nethttp "net/http"
	"net/http/httptest"
	"testing"
)

func TestFormPagesPreserveSameOrigin(t *testing.T) {
	s := &Server{}
	handler := s.middleware(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, _ *nethttp.Request) {
		w.WriteHeader(nethttp.StatusOK)
	}))
	for _, path := range []string{"/admin/login", "/portal/login", "/admin/users", "/portal/enroll"} {
		t.Run(path, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(nethttp.MethodGet, "https://mfa.example.com"+path, nil))
			if got := response.Header().Get("Referrer-Policy"); got != "same-origin" {
				t.Fatalf("Referrer-Policy = %q, want same-origin", got)
			}
		})
	}
}

func TestSameOriginPost(t *testing.T) {
	tests := []struct {
		name      string
		env       string
		publicURL string
		request   string
		origin    string
		want      bool
	}{
		{name: "request origin", env: "production", publicURL: "https://mfa.example.com", request: "http://127.0.0.1:8080/admin/login", origin: "http://127.0.0.1:8080", want: true},
		{name: "configured reverse proxy origin", env: "production", publicURL: "https://mfa.example.com", request: "http://app:8080/admin/login", origin: "https://mfa.example.com", want: true},
		{name: "host prefix attack", env: "production", publicURL: "https://mfa.example.com", request: "https://mfa.example.com/admin/login", origin: "https://mfa.example.com.attacker.test", want: false},
		{name: "null development loopback", env: "development", publicURL: "http://127.0.0.1:8080", request: "http://app:8080/admin/login", origin: "null", want: true},
		{name: "null production loopback", env: "production", publicURL: "http://127.0.0.1:8080", request: "http://app:8080/admin/login", origin: "null", want: false},
		{name: "null development public host", env: "development", publicURL: "http://mfa.example.com", request: "http://app:8080/admin/login", origin: "null", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Server{cfg: Config{Env: tt.env, PublicURL: tt.publicURL}}
			r := httptest.NewRequest("POST", tt.request, nil)
			r.Header.Set("Origin", tt.origin)
			if got := s.sameOriginPost(r); got != tt.want {
				t.Fatalf("sameOriginPost() = %v, want %v", got, tt.want)
			}
		})
	}
}
