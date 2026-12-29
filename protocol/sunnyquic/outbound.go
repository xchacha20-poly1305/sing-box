package sunnyquic

import (
	"context"
	"net"
	"net/netip"
	"os"

	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/xchacha20-poly1305/sing-shadowquic"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.SunnyQUICOutboundOptions](registry, C.TypeSunnyQUIC, NewOutbound)
}

var (
	_ adapter.OutboundWithMultiplex   = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
	_ adapter.IdleConnectionKeeper    = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	logger logger.ContextLogger
	client *shadowquic.SunnyClient
}

func NewOutbound(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, options option.SunnyQUICOutboundOptions) (adapter.Outbound, error) {
	if options.TLS == nil || !options.TLS.Enabled {
		return nil, C.ErrTLSRequired
	}
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}
	if options.Username == "" || options.Password == "" {
		return nil, E.New("missing SunnyQUIC username or password")
	}
	tlsOptions := *options.TLS
	if tlsOptions.JLS != nil && tlsOptions.JLS.Enabled {
		return nil, E.New("SunnyQUIC does not support JLS")
	}
	if len(tlsOptions.ALPN) == 0 {
		tlsOptions.ALPN = []string{http3.NextProtoH3}
	}
	tlsConfig, err := tls.NewSTDClient(ctx, logger, options.Server, tlsOptions)
	if err != nil {
		return nil, err
	}
	extraPaths, err := buildExtraPaths(ctx, options)
	if err != nil {
		return nil, err
	}
	sunnyClient, err := shadowquic.NewSunnyClient(shadowquic.SunnyClientOptions{
		ExtraPaths:        extraPaths,
		MaxPaths:          options.MaxPaths,
		Context:           ctx,
		Dialer:            outboundDialer,
		ServerAddress:     options.Build(),
		TLSConfig:         tlsConfig,
		Username:          options.Username,
		Password:          options.Password,
		UDPStream:         options.UDPOverStream,
		ZeroRTTHandshake:  options.ZeroRTTHandshake,
		CongestionControl: options.CongestionControl,
		Brutal:            brutalOptions(options.Brutal),
		QUICOptions:       quicOptions(options.QUICOptions, options.UDPGSO),
		MinPacketSize:     options.MinPacketSize,
		Logger:            logger,
	})
	if err != nil {
		return nil, err
	}
	return &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(C.TypeSunnyQUIC, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		logger:  logger,
		client:  sunnyClient,
	}, nil
}

func (o *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		ctx, metadata := adapter.ExtendContext(ctx)
		metadata.Outbound = o.Tag()
		metadata.Destination = destination
		o.logger.InfoContext(ctx, "outbound connection to ", destination)
		return o.client.DialConn(ctx, destination)
	case N.NetworkUDP:
		conn, err := o.ListenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(conn, destination), nil
	default:
		return nil, E.New("unsupported network: ", network)
	}
}

func (o *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = o.Tag()
	metadata.Destination = destination
	o.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	return o.client.ListenPacket(ctx)
}

func (o *Outbound) InterfaceUpdated(context.Context) {
	_ = o.client.CloseWithError(E.New("network changed"))
}

func (o *Outbound) MultiplexEnabled() bool {
	return true
}

func (o *Outbound) SetKeepIdleConnections(keep bool) {
	o.client.SetKeepIdleConnections(keep)
}

func (o *Outbound) CloseIdleConnections() {
	o.client.CloseIdleConnections()
}

func (o *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(func() error {
		return o.client.CloseWithError(os.ErrClosed)
	})
	return nil
}

func buildExtraPaths(ctx context.Context, options option.SunnyQUICOutboundOptions) ([]shadowquic.SunnyExtraPath, error) {
	if len(options.ExtraPaths) == 0 {
		return nil, nil
	}
	extraPaths := make([]shadowquic.SunnyExtraPath, 0, len(options.ExtraPaths))
	for _, path := range options.ExtraPaths {
		if path.Server == "" {
			path.Server = options.Server
		}
		if path.ServerPort == 0 {
			path.ServerPort = options.ServerPort
		}
		extraPath := shadowquic.SunnyExtraPath{
			ServerAddress: path.Build(),
		}
		if path.ServerIsDomain() != options.ServerIsDomain() || path.BindInterface != "" || path.Inet4BindAddress != nil || path.Inet6BindAddress != nil {
			childDialerOptions := options.DialerOptions
			if path.BindInterface != "" {
				childDialerOptions.BindInterface = path.BindInterface
			}
			if path.Inet4BindAddress != nil {
				childDialerOptions.Inet4BindAddress = &option.BindAddress{Addr: path.Inet4BindAddress.Build(netip.Addr{})}
			}
			if path.Inet6BindAddress != nil {
				childDialerOptions.Inet6BindAddress = &option.BindAddress{Addr: path.Inet6BindAddress.Build(netip.Addr{})}
			}
			pathDialer, err := dialer.New(ctx, childDialerOptions, path.ServerIsDomain())
			if err != nil {
				return nil, E.Cause(err, "create extra path dialer")
			}
			extraPath.Dialer = pathDialer
		}
		extraPaths = append(extraPaths, extraPath)
	}
	return extraPaths, nil
}
