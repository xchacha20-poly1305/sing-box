//go:build with_utls

package shadowquic

import (
	"context"
	"crypto/x509"
	"net"
	"os"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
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
	outbound.Register[option.ShadowQUICOutboundOptions](registry, C.TypeShadowQUIC, NewOutbound)
}

var (
	_ adapter.OutboundWithMultiplex   = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
	_ adapter.IdleConnectionKeeper    = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	logger logger.ContextLogger
	client *shadowquic.Client
}

func NewOutbound(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, options option.ShadowQUICOutboundOptions) (adapter.Outbound, error) {
	if options.TLS == nil || !options.TLS.Enabled {
		return nil, C.ErrTLSRequired
	}
	if options.TLS.JLS == nil || !options.TLS.JLS.Enabled {
		return nil, E.New("missing JLS options")
	}
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}
	if options.TLS.JLS.IV == "" || options.TLS.JLS.Password == "" {
		return nil, E.New("missing JLS iv or password")
	}
	rootCAs := adapter.RootPoolFromContext(ctx)
	cert, err := readPEM(ctx, options.TLS.Certificate, options.TLS.CertificatePath)
	if err != nil {
		return nil, E.Cause(err, "read certificate")
	}
	if cert != nil {
		if rootCAs == nil {
			rootCAs = x509.NewCertPool()
		} else {
			rootCAs = rootCAs.Clone()
		}
		if !rootCAs.AppendCertsFromPEM(cert) {
			return nil, E.New("invalid CA certificate")
		}
	}
	shadowClient, err := shadowquic.NewClient(shadowquic.ClientOptions{
		Context:                     ctx,
		FEC:                         fecOptions(options.FEC),
		Dialer:                      outboundDialer,
		ServerAddress:               options.Build(),
		HopInterval:                 options.HopInterval.Build(),
		HopIntervalJitter:           options.HopIntervalJitter.Build(),
		Username:                    options.TLS.JLS.IV,
		Password:                    options.TLS.JLS.Password,
		ServerName:                  options.TLS.ServerName,
		ALPN:                        options.TLS.ALPN,
		UDPStream:                   options.UDPOverStream,
		ZeroRTTHandshake:            options.ZeroRTTHandshake,
		CongestionControl:           options.CongestionControl,
		Brutal:                      brutalOptions(options.Brutal),
		EnableMTUBlackHoleDetection: options.EnableMTUBlackHoleDetection,
		MinPacketSize:               options.MinPacketSize,
		QUICOptions:                 quicOptions(options.QUICOptions, options.UDPGSO),
		MTUBlackHoleThreshold:       options.MTUBlackHoleThreshold,
		RootCAs:                     rootCAs,
		Logger:                      logger,
	})
	if err != nil {
		return nil, err
	}
	return &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(C.TypeShadowQUIC, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		logger:  logger,
		client:  shadowClient,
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
