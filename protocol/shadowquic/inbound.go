//go:build with_utls

package shadowquic

import (
	"cmp"
	"context"
	"net"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/uot"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/auth"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	utls "github.com/metacubex/utls"
	"github.com/xchacha20-poly1305/sing-shadowquic"
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.ShadowQUICInboundOptions](registry, C.TypeShadowQUIC, NewInbound)
}

type Inbound struct {
	inbound.Adapter
	router   adapter.ConnectionRouterEx
	logger   log.ContextLogger
	listener *listener.Listener

	server *shadowquic.Service[string]
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.ShadowQUICInboundOptions) (adapter.Inbound, error) {
	t := options.TLS
	if t == nil || !t.Enabled {
		return nil, C.ErrTLSRequired
	}
	if t.JLS == nil || !t.JLS.Enabled {
		return nil, E.New("missing JLS options")
	}
	options.UDPFragmentDefault = true
	h := &Inbound{
		Adapter: inbound.NewAdapter(C.TypeShadowQUIC, tag),
		router:  uot.NewRouter(router, logger),
		logger:  logger,
		listener: listener.New(listener.Options{
			Context: ctx,
			Logger:  logger,
			Listen:  options.ListenOptions,
		}),
	}
	serviceOptions := shadowquic.ServiceOptions{
		Context:                     ctx,
		Logger:                      logger,
		Handler:                     h,
		ServerName:                  t.ServerName,
		ALPN:                        t.ALPN,
		FEC:                         fecOptions(options.FEC),
		EnableMTUBlackHoleDetection: options.EnableMTUBlackHoleDetection,
		MTUBlackHoleThreshold:       options.MTUBlackHoleThreshold,
		MinPacketSize:               options.MinPacketSize,
		QUICOptions:                 quicOptions(options.QUICOptions, options.UDPGSO),
		CongestionControl:           options.CongestionControl,
		Brutal:                      brutalOptions(options.Brutal),
		ZeroRTTHandshake:            options.ZeroRTTHandshake,
		UDPTimeout:                  cmp.Or(time.Duration(options.UDPTimeout), C.UDPTimeout),
	}
	cert, err := readPEM(ctx, t.Certificate, t.CertificatePath)
	if err != nil {
		return nil, E.Cause(err, "read certificate")
	}
	key, err := readPEM(ctx, t.Key, t.KeyPath)
	if err != nil {
		return nil, E.Cause(err, "read private key")
	}
	if cert != nil || key != nil {
		pair, err := utls.X509KeyPair(cert, key)
		if err != nil {
			return nil, E.Cause(err, "load certificate and key")
		}
		serviceOptions.Certificates = []utls.Certificate{pair}
	}
	if fallback := t.JLS.Fallback; fallback != nil {
		if !fallback.Build().IsValid() || fallback.ServerPort == 0 || fallback.IdleTimeout < 0 {
			return nil, E.New("invalid JLS fallback address or idle_timeout")
		}
		serviceOptions.JLSUpstream = fallback.Build().String()
		serviceOptions.JLSUpstreamRateLimit = fallback.RateLimit
		serviceOptions.JLSUpstreamIdleTimeout = fallback.IdleTimeout.Build()
		serviceOptions.JLSUpstreamDialer, err = dialer.New(ctx, fallback.DialerOptions, fallback.ServerIsDomain())
		if err != nil {
			return nil, E.Cause(err, "create JLS fallback dialer")
		}
	}
	h.server, err = shadowquic.NewService[string](serviceOptions)
	if err != nil {
		return nil, err
	}
	return h.withUsers(t.JLS.Users)
}

func (h *Inbound) withUsers(users []auth.User) (adapter.Inbound, error) {
	if len(users) == 0 {
		return nil, E.New("missing users")
	}
	names := make([]string, len(users))
	passwords := make([]string, len(users))
	seen := make(map[string]bool, len(users))
	for i, user := range users {
		if user.Username == "" || user.Password == "" {
			return nil, E.New("missing username or password for user ", i)
		}
		if seen[user.Username] {
			return nil, E.New("duplicate username for user ", i)
		}
		seen[user.Username] = true
		names[i] = user.Username
		passwords[i] = user.Password
	}
	h.server.UpdateUsers(names, names, passwords)
	return h, nil
}

func (h *Inbound) metadata(ctx context.Context, source, destination M.Socksaddr) adapter.InboundContext {
	user, _ := auth.UserFromContext[string](ctx)
	return adapter.InboundContext{
		Inbound:     h.Tag(),
		InboundType: h.Type(),
		User:        user,
		//nolint:staticcheck
		InboundDetour:     h.listener.ListenOptions().Detour,
		OriginDestination: h.listener.UDPAddr(),
		Source:            source,
		Destination:       destination,
	}
}

func (h *Inbound) NewConnectionEx(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx = log.ContextWithNewID(ctx)
	metadata := h.metadata(ctx, source, destination)
	h.logger.InfoContext(ctx, "[", metadata.User, "] inbound connection from ", source, " to ", destination)
	h.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (h *Inbound) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx = log.ContextWithNewID(ctx)
	metadata := h.metadata(ctx, source, destination)
	h.logger.InfoContext(ctx, "[", metadata.User, "] inbound packet connection from ", source, " to ", destination)
	h.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	packetConn, err := h.listener.ListenUDP()
	if err != nil {
		return err
	}
	scope.Add(h.listener.Close)
	err = h.server.Start(packetConn)
	if err != nil {
		return err
	}
	scope.Add(h.server.Close)
	return nil
}
