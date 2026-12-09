package radiusserver

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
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
	"layeh.com/radius/rfc2869"
)

type Server struct {
	packet                      *radius.PacketServer
	store                       *store.Store
	cipher                      *security.Cipher
	auth                        *auth.Service
	logger                      *slog.Logger
	delimiter                   string
	requireMessageAuthenticator bool
	metrics                     *observability.Metrics
}

func New(address, delimiter string, requireMessageAuthenticator bool, repository *store.Store, cipher *security.Cipher, authService *auth.Service, logger *slog.Logger, metrics *observability.Metrics) *Server {
	s := &Server{store: repository, cipher: cipher, auth: authService, logger: logger, delimiter: delimiter, requireMessageAuthenticator: requireMessageAuthenticator, metrics: metrics}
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
	if request.Code != radius.CodeAccessRequest || !s.validRequest(request.Packet) {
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
	response := request.Response(code)
	for _, avp := range request.Attributes {
		if avp.Type == rfc2865.ProxyState_Type {
			response.Add(avp.Type, avp.Attribute)
		}
	}
	// Put the RFC 3579 Message-Authenticator first in every reply.
	response.Attributes = append(radius.Attributes{{Type: rfc2869.MessageAuthenticator_Type, Attribute: make(radius.Attribute, md5.Size)}}, response.Attributes...)
	mac, err := messageAuthenticator(response)
	if err != nil {
		s.logger.Error("failed to sign RADIUS response", "component", "radius", "client_ip", ip)
		return
	}
	response.Attributes[0].Attribute = mac
	if err := w.Write(response); err != nil {
		s.logger.Error("failed to write RADIUS response", "component", "radius", "client_ip", ip, "error", err.Error())
	}
}

func (s *Server) validRequest(packet *radius.Packet) bool {
	if _, eap := packet.Lookup(rfc2869.EAPMessage_Type); eap {
		return false
	}
	values, err := rfc2869.MessageAuthenticator_Gets(packet)
	if err != nil || len(values) > 1 {
		return false
	}
	if len(values) == 0 {
		_, proxied := packet.Lookup(rfc2865.ProxyState_Type)
		return !s.requireMessageAuthenticator && !proxied
	}
	if len(values[0]) != md5.Size {
		return false
	}
	mac, err := messageAuthenticator(packet)
	return err == nil && hmac.Equal(mac, values[0])
}

func messageAuthenticator(packet *radius.Packet) ([]byte, error) {
	unsigned := *packet
	unsigned.Attributes = make(radius.Attributes, 0, len(packet.Attributes))
	for _, avp := range packet.Attributes {
		if avp.Type == rfc2869.MessageAuthenticator_Type {
			unsigned.Add(avp.Type, make(radius.Attribute, md5.Size))
		} else {
			unsigned.Attributes = append(unsigned.Attributes, avp)
		}
	}
	data, err := unsigned.MarshalBinary()
	if err != nil {
		return nil, err
	}
	// RADIUS Message-Authenticator uses HMAC-MD5 as specified by RFC 3579.
	mac := hmac.New(md5.New, packet.Secret)
	mac.Write(data)
	return mac.Sum(nil), nil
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
