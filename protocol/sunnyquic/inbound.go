package sunnyquic

import (
	"cmp"
	"context"
	"net"
	"time"

	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/common/uot"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/auth"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/xchacha20-poly1305/sing-shadowquic"
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.SunnyQUICInboundOptions](registry, C.TypeSunnyQUIC, NewInbound)
}

type Inbound struct {
	inbound.Adapter
	router    adapter.ConnectionRouterEx
	logger    log.ContextLogger
	listener  *listener.Listener
	tlsConfig tls.ServerConfig
	server    *shadowquic.SunnyService[string]
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.SunnyQUICInboundOptions) (adapter.Inbound, error) {
	if options.TLS == nil || !options.TLS.Enabled {
		return nil, C.ErrTLSRequired
	}
	tlsOptions := *options.TLS
	if tlsOptions.JLS != nil && tlsOptions.JLS.Enabled {
		return nil, E.New("SunnyQUIC does not support JLS")
	}
	if options.MaxPaths > 16 {
		return nil, E.New("SunnyQUIC supports up to 16 paths")
	}
	if len(tlsOptions.ALPN) == 0 {
		tlsOptions.ALPN = []string{http3.NextProtoH3}
	}
	config, err := tls.NewServer(ctx, logger, tlsOptions)
	if err != nil {
		return nil, err
	}
	options.UDPFragmentDefault = true
	h := &Inbound{
		Adapter:  inbound.NewAdapter(C.TypeSunnyQUIC, tag),
		router:   uot.NewRouter(router, logger),
		logger:   logger,
		listener: listener.New(listener.Options{Context: ctx, Logger: logger, Listen: options.ListenOptions}),
	}
	h.tlsConfig = config
	h.server, err = shadowquic.NewSunnyService[string](shadowquic.SunnyServiceOptions{
		Context:           ctx,
		Logger:            logger,
		Handler:           h,
		TLSConfig:         config,
		MaxPaths:          options.MaxPaths,
		AuthTimeout:       options.AuthTimeout.Build(),
		QUICOptions:       quicOptions(options.QUICOptions, options.UDPGSO),
		MinPacketSize:     options.MinPacketSize,
		CongestionControl: options.CongestionControl,
		Brutal:            brutalOptions(options.Brutal),
		ZeroRTTHandshake:  options.ZeroRTTHandshake,
		UDPTimeout:        cmp.Or(time.Duration(options.UDPTimeout), C.UDPTimeout),
	})
	if err != nil {
		return nil, err
	}
	return h.withUsers(options.Users)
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
	err := h.tlsConfig.Start()
	if err != nil {
		return err
	}
	scope.Add(h.tlsConfig.Close)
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
