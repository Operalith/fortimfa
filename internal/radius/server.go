package radiusserver

import (
	"context"
	"fmt"
	"log"
	"log/slog"
	"net"
	"os"
	"strings"

	"github.com/Operalith/fortimfa/internal/auth"
	"github.com/Operalith/fortimfa/internal/observability"
	"github.com/Operalith/fortimfa/internal/security"
	"github.com/Operalith/fortimfa/internal/store"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
)

type Server struct {
	packet    *radius.PacketServer
	store     *store.Store
	cipher    *security.Cipher
	auth      *auth.Service
	logger    *slog.Logger
	delimiter string
	metrics   *observability.Metrics
}

func New(address, delimiter string, repository *store.Store, cipher *security.Cipher, authService *auth.Service, logger *slog.Logger, metrics *observability.Metrics) *Server {
	s := &Server{store: repository, cipher: cipher, auth: authService, logger: logger, delimiter: delimiter, metrics: metrics}
	s.packet = &radius.PacketServer{Addr: address, SecretSource: s, Handler: s, ErrorLog: log.New(os.Stderr, "radius: ", log.LstdFlags)}
	return s
}

func (s *Server) ListenAndServe() error              { return s.packet.ListenAndServe() }
func (s *Server) Serve(conn net.PacketConn) error    { return s.packet.Serve(conn) }
func (s *Server) Shutdown(ctx context.Context) error { return s.packet.Shutdown(ctx) }

func (s *Server) RADIUSSecret(ctx context.Context, remoteAddr net.Addr) ([]byte, error) {
	ip := addressIP(remoteAddr)
	client, err := s.store.RadiusClientByIP(ctx, ip)
	if err != nil || client.SharedSecretCiphertext == "" {
		return nil, nil
	}
	secret, err := s.cipher.Decrypt(client.SharedSecretCiphertext)
	if err != nil {
		s.logger.Error("failed to decrypt RADIUS client secret", "component", "radius", "client_ip", ip)
		return nil, nil
	}
	return secret, nil
}

func (s *Server) ServeRADIUS(w radius.ResponseWriter, request *radius.Request) {
	s.metrics.RadiusRequests.Add(1)
	if request.Code != radius.CodeAccessRequest {
		return
	}
	ip := addressIP(request.RemoteAddr)
	client, err := s.store.RadiusClientByIP(request.Context(), ip)
	if err != nil {
		return
	}
	username := rfc2865.UserName_GetString(request.Packet)
	combined := rfc2865.UserPassword_GetString(request.Packet)
	password, second := "", ""
	if index := strings.LastIndex(combined, s.delimiter); index >= 0 {
		password, second = combined[:index], combined[index+len(s.delimiter):]
	}
	result := s.auth.Authenticate(request.Context(), username, password, second, auth.Metadata{Source: "radius", SourceIP: ip, RadiusClientID: client.ID})
	code := radius.CodeAccessReject
	if result.OK {
		code = radius.CodeAccessAccept
	}
	if err := w.Write(request.Response(code)); err != nil {
		s.logger.Error("failed to write RADIUS response", "component", "radius", "client_ip", ip, "error", err.Error())
	}
}

func addressIP(addr net.Addr) string {
	host, _, err := net.SplitHostPort(addr.String())
	if err == nil {
		return host
	}
	if ip := net.ParseIP(addr.String()); ip != nil {
		return ip.String()
	}
	return ""
}

var _ = fmt.Sprintf
