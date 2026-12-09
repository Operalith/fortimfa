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
	"github.com/Operalith/fortimfa/internal/config"
	"github.com/Operalith/fortimfa/internal/observability"
	"github.com/Operalith/fortimfa/internal/security"
	"github.com/Operalith/fortimfa/internal/store"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2869"
)

type Server struct {
	packet  *radius.PacketServer
	store   *store.Store
	cipher  *security.Cipher
	auth    *auth.Service
	logger  *slog.Logger
	config  config.RadiusConfig
	metrics *observability.Metrics
}

func New(cfg config.RadiusConfig, repository *store.Store, cipher *security.Cipher, authService *auth.Service, logger *slog.Logger, metrics *observability.Metrics) *Server {
	s := &Server{store: repository, cipher: cipher, auth: authService, logger: logger, config: cfg, metrics: metrics}
	s.packet = &radius.PacketServer{Addr: cfg.Address, SecretSource: s, Handler: s, ErrorLog: log.New(os.Stderr, "radius: ", log.LstdFlags)}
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
	response := request.Response(radius.CodeAccessReject)
	if s.config.PilotUsername == "" || strings.EqualFold(strings.TrimSpace(username), s.config.PilotUsername) {
		credential := rfc2865.UserPassword_GetString(request.Packet)
		meta := auth.Metadata{Source: "radius", SourceIP: ip, RadiusClientID: client.ID, RequireDirectory: s.config.RequireDirectory}
		if s.config.Challenge {
			s.challenge(request, response, username, credential, meta)
		} else if _, hasState := request.Lookup(rfc2865.State_Type); !hasState {
			password, second := "", ""
			if index := strings.LastIndex(credential, s.config.PasswordDelimiter); index >= 0 {
				password, second = credential[:index], credential[index+len(s.config.PasswordDelimiter):]
			}
			if s.auth.Authenticate(request.Context(), username, password, second, meta).OK {
				response.Code = radius.CodeAccessAccept
			}
		}
	}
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

func (s *Server) challenge(request *radius.Request, response *radius.Packet, username, credential string, meta auth.Metadata) {
	states, err := rfc2865.State_Gets(request.Packet)
	if err != nil || len(states) > 1 {
		return
	}
	if len(states) == 1 {
		// 32 random bytes encoded as unpadded base64url.
		if len(states[0]) == 43 && s.auth.CompleteRADIUSChallenge(request.Context(), username, string(states[0]), credential, meta).OK {
			response.Code = radius.CodeAccessAccept
		}
		return
	}
	if state := s.auth.BeginRADIUSChallenge(request.Context(), username, credential, meta); state != "" {
		response.Code = radius.CodeAccessChallenge
		_ = rfc2865.State_SetString(response, state)
		_ = rfc2865.ReplyMessage_SetString(response, "Enter your authenticator code")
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
		return !s.config.RequireMessageAuthenticator && !s.config.Challenge && !proxied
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
