package easyconnect

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/iponly"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/device"
	easyconnecttransport "github.com/sagernet/sing-box/transport/easyconnect"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/xchacha20-poly1305/sing-easyconnect"
	"go4.org/netipx"
)

var (
	_ adapter.OutboundWithPreferredRoutes = (*Endpoint)(nil)
	_ adapter.FlowOutbound                = (*Endpoint)(nil)
	_ adapter.InterfaceUpdateListener     = (*Endpoint)(nil)
	_ adapter.OnDemandEndpoint            = (*Endpoint)(nil)
	_ dialer.PacketDialerWithDestination  = (*Endpoint)(nil)
	_ tun.Port                            = (*Endpoint)(nil)
)

type Endpoint struct {
	endpointBase
	loopContext        context.Context
	cancelLoop         context.CancelFunc
	dnsRouter          adapter.DNSRouter
	client             *easyconnect.Client
	deviceOptions      *device.Options
	device             device.Device
	onDemand           bool
	startup            *endpoint.StartupCoordinator
	startupGraph       *endpoint.StartupGraph
	server             string
	stateAccess        sync.Mutex
	state              atomic.Pointer[clientState]
	dnsTransportAccess sync.Mutex
	dnsTransport       *DNSTransport
	deviceStarted      bool
	statusAccess       sync.Mutex
	statusUpdated      chan struct{}
	terminalError      string
	cycleError         error
}

type clientState struct {
	started           bool
	tunnelConfigured  bool
	dnsConfigured     bool
	dnsEverConfigured bool
	dnsConfigErr      error
	localAddresses    []netip.Prefix
	routeSet          *netipx.IPSet
	preferredDomains  map[string]bool
	configuration     easyconnecttransport.Configuration
	tunnelInfo        adapter.EasyConnectTunnelInfo
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.EasyConnectEndpointOptions) (adapter.Endpoint, error) {
	if err := options.TCPCongestionControl.Validate(); err != nil {
		return nil, err
	}
	loopContext, cancelLoop := context.WithCancel(ctx)
	easyConnectEndpoint := &Endpoint{
		endpointBase: endpointBase{
			Adapter: endpoint.NewAdapterWithDialerOptions(C.TypeEasyConnect, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.DialerOptions),
			router:  router,
			logger:  logger,
		},
		loopContext:   loopContext,
		cancelLoop:    cancelLoop,
		dnsRouter:     service.FromContext[adapter.DNSRouter](ctx),
		statusUpdated: make(chan struct{}),
		onDemand:      options.OnDemand,
		startup:       endpoint.NewStartupCoordinator(tag),
		startupGraph:  endpoint.StartupGraphFromContext(ctx),
	}
	easyConnectEndpoint.state.Store(new(clientState))
	success := false
	defer func() {
		if success {
			return
		}
		if easyConnectEndpoint.device != nil {
			_ = easyConnectEndpoint.device.Close()
		}
		cancelLoop()
	}()
	server := options.Server
	if !strings.Contains(server, "://") {
		server = "https://" + server
	}
	serverURL, err := url.Parse(server)
	if err != nil {
		return nil, E.Cause(err, "parse server")
	}
	serverPort := cmp.Or(serverURL.Port(), "443")
	easyConnectEndpoint.server = net.JoinHostPort(serverURL.Hostname(), serverPort)
	serverAddress, serverAddressErr := netip.ParseAddr(serverURL.Hostname())
	remoteIsDomain := serverURL.Hostname() != "" && serverAddressErr != nil && !serverAddress.IsValid()
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   remoteIsDomain,
		ResolverOnDetour: true,
		NewDialer:        true,
	})
	if err != nil {
		return nil, err
	}
	udpTimeout := cmp.Or(options.UDPTimeout.Build(), C.UDPTimeout)
	gso := options.System
	if options.GSO != nil {
		gso = *options.GSO
	}
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	easyConnectEndpoint.deviceOptions = &device.Options{
		Context:              ctx,
		Logger:               logger,
		System:               options.System,
		GSO:                  gso,
		Handler:              easyConnectEndpoint,
		UDPTimeout:           udpTimeout,
		ICMPTimeout:          C.ICMPTimeout,
		UDPMapping:           tun.NATMapping(options.UDPMapping),
		UDPFiltering:         tun.NATFiltering(options.UDPFiltering),
		UDPNATMax:            options.UDPNATMax,
		TCPCongestionControl: string(options.TCPCongestionControl),
		InterfaceFinder:      networkManager.InterfaceFinder(),
		Name:                 options.Name,
		NamePrefix:           "ec",
		MTU:                  easyconnecttransport.DefaultMTU,
		PacketFrontHeadroom:  easyconnect.PacketHeadroom,
		Configuration: device.Configuration{
			MTU: easyconnecttransport.DefaultMTU,
		},
	}
	clientOptions, err := easyConnectEndpoint.buildClientOptions(options, outboundDialer)
	if err != nil {
		return nil, err
	}
	client, err := easyconnect.NewClient(clientOptions)
	if err != nil {
		return nil, err
	}
	easyConnectEndpoint.client = client
	success = true
	return easyConnectEndpoint, nil
}

func (e *Endpoint) buildClientOptions(options option.EasyConnectEndpointOptions, outboundDialer N.Dialer) (easyconnect.ClientOptions, error) {
	var tlsConfig *tls.Config
	if options.TLS.Insecure {
		tlsConfig = &tls.Config{InsecureSkipVerify: true}
	}
	certificateAuthority, err := materialSource("tls.certificate_authority", options.TLS.CertificateAuthority, options.TLS.CertificateAuthorityPath)
	if err != nil {
		return easyconnect.ClientOptions{}, err
	}
	return easyconnect.ClientOptions{
		Context:                           e.loopContext,
		Server:                            options.Server,
		Username:                          options.Username,
		Password:                          options.Password,
		Device:                            options.Device,
		Language:                          options.Language,
		MTU:                               options.MTU,
		QueueLength:                       options.QueueLength,
		KeepAliveInterval:                 time.Duration(options.KeepAliveInterval),
		KeepAliveTimeout:                  time.Duration(options.KeepAliveTimeout),
		KeepAliveSequenceDisguiseDisabled: options.KeepAliveSequenceDisguiseDisabled,
		DataChannelTimeout:                time.Duration(options.DataChannelTimeout),
		DataChannelKeepAliveInterval:      time.Duration(options.DataChannelKeepAliveInterval),
		DataChannelKeepAliveDestination:   common.PtrValueOrDefault((*netip.Addr)(options.DataChannelKeepAliveDestination)),
		DataChannelKeepAliveTimeout:       time.Duration(options.DataChannelKeepAliveTimeout),
		ReconnectTimeout:                  time.Duration(options.ReconnectTimeout),
		ResourceRoutesDisabled:            options.ResourceRoutesDisabled,
		ResourceFilterDisabled:            options.ResourceFilterDisabled,
		TLSConfig: easyconnect.ClientTLSOptions{
			Config:               tlsConfig,
			ServerName:           options.TLS.ServerName,
			Insecure:             options.TLS.Insecure,
			SystemTrustDisabled:  options.TLS.SystemTrustDisabled,
			CertificateAuthority: certificateAuthority,
		},
		Dialer:        &easyConnectUnderlayDialer{Dialer: endpoint.WrapUnderlayDialer(outboundDialer, e.startup.Node()), endpoint: e},
		Logger:        e.logger,
		OnTunnelEvent: e.handleTunnelEvent,
	}, nil
}

func (e *Endpoint) handleTunnelEvent(event easyconnect.TunnelEvent) error {
	if event.Reason == easyconnect.TunnelEventDisconnect {
		e.handleTunnelDisconnect()
		return nil
	}
	return e.handleTunnelConfiguration(event)
}

func (e *Endpoint) handleTunnelDisconnect() {
	defer e.notifyStatusUpdated()
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	e.updateState(func(state *clientState) {
		state.tunnelConfigured = false
		state.dnsConfigured = false
		state.dnsConfigErr = nil
		state.localAddresses = nil
		state.routeSet = nil
		state.preferredDomains = nil
	})
}

func (e *Endpoint) handleTunnelConfiguration(event easyconnect.TunnelEvent) error {
	configuration := configurationFromClientEvent(event)
	defer e.notifyStatusUpdated()
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	e.updateState(func(state *clientState) {
		state.tunnelConfigured = false
		state.dnsConfigured = false
		state.dnsConfigErr = nil
	})
	routeSet, err := buildIPSet(configuration.Routes)
	if err != nil {
		return E.Cause(err, "build route set")
	}
	err = e.device.UpdateConfiguration(device.Configuration{
		MTU:     configuration.MTU,
		Address: configuration.Addresses,
	})
	if err != nil {
		return E.Cause(err, "update device configuration")
	}
	if !e.deviceStarted {
		err = e.device.Start()
		if err != nil {
			return E.Cause(err, "start device")
		}
		e.deviceStarted = true
	}
	preferredDomains := buildPreferredDomains(configuration)
	var ipv4Addresses []netip.Prefix
	for _, address := range configuration.Addresses {
		if address.Addr().Is4() {
			ipv4Addresses = append(ipv4Addresses, address)
		}
	}
	connectedSince := time.Now()
	e.updateState(func(state *clientState) {
		state.tunnelConfigured = true
		state.localAddresses = configuration.Addresses
		state.routeSet = routeSet
		state.preferredDomains = preferredDomains
		state.configuration = configuration
		state.tunnelInfo = adapter.EasyConnectTunnelInfo{
			Server:         e.server,
			IPv4:           ipv4Addresses,
			DNS:            configuration.DNS,
			MTU:            configuration.MTU,
			ConnectedSince: connectedSince,
		}
	})
	e.dnsTransportAccess.Lock()
	dnsTransport := e.dnsTransport
	e.dnsTransportAccess.Unlock()
	var dnsErr error
	if dnsTransport != nil {
		dnsErr = dnsTransport.updateConfiguration(configuration)
	}
	e.updateState(func(state *clientState) {
		if state.tunnelConfigured {
			state.dnsConfigured = dnsErr == nil
			if dnsErr == nil {
				state.dnsEverConfigured = true
			}
			state.dnsConfigErr = dnsErr
		}
	})
	if e.ready() {
		e.startup.MarkReady()
	}
	return nil
}

func (e *Endpoint) updateState(update func(state *clientState)) {
	newState := *e.state.Load()
	update(&newState)
	e.state.Store(&newState)
}

func (e *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		scope.Add(func() error {
			e.notifyStatusUpdated()
			return nil
		})
		scope.Add(func() error {
			e.cancelLoop()
			return nil
		})
		e.deviceOptions.MemoryPressure = oomkiller.MemoryPressure(e.loopContext)
		tunnelDevice, err := device.New(*e.deviceOptions)
		if err != nil {
			return err
		}
		scope.Add(tunnelDevice.Close)
		tunnelDevice.SetPacketWriter(e.writePacketBuffers)
		e.device = tunnelDevice
		e.deviceOptions = nil
		e.startup.Initialize(scope, e.logger, true, e.notifyStatusUpdated)
	case adapter.StartStatePostStart:
		if err := e.ensureStarted(scope.Context()); err != nil {
			return err
		}
		e.startup.EnableInbound()
	}
	return nil
}

func (e *Endpoint) ensureStarted(ctx context.Context) error {
	if err := endpoint.CheckDirectSelf(ctx, e.startup.Node()); err != nil {
		return err
	}
	return e.startup.EnsureStarted(ctx, e.startupGraph, func(scope *adapter.Scope) error {
		var loopGroup sync.WaitGroup
		scope.Add(func() error {
			loopGroup.Wait()
			return nil
		})
		err := e.client.Start()
		if err != nil {
			return err
		}
		scope.Add(e.client.Close)
		e.stateAccess.Lock()
		e.updateState(func(state *clientState) {
			state.started = true
		})
		e.stateAccess.Unlock()
		e.notifyStatusUpdated()
		scope.Add(func() error {
			e.stateAccess.Lock()
			e.updateState(func(state *clientState) {
				state.started = false
			})
			e.stateAccess.Unlock()
			e.notifyStatusUpdated()
			return nil
		})
		loopGroup.Go(func() {
			e.readLoop(scope.Context())
		})
		return nil
	})
}

func (e *Endpoint) setCycleError(err error) {
	e.statusAccess.Lock()
	e.cycleError = err
	e.notifyStatusUpdatedLocked()
	e.statusAccess.Unlock()
}

func (e *Endpoint) readyForDNS() bool {
	state := e.state.Load()
	return state.started && state.tunnelConfigured && state.dnsConfigured && e.client.Ready()
}

func (e *Endpoint) readyCondition(requireDNS bool) bool {
	if requireDNS {
		return e.readyForDNS()
	}
	return e.ready()
}

type easyConnectUnderlayDialer struct {
	N.Dialer
	endpoint *Endpoint
}

func (d *easyConnectUnderlayDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		if endpoint.IsStartupFastFailError(err) {
			d.endpoint.setCycleError(err)
		}
		return nil, err
	}
	d.endpoint.setCycleError(nil)
	return conn, nil
}

func (d *easyConnectUnderlayDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, err := d.Dialer.ListenPacket(ctx, destination)
	if err != nil {
		if endpoint.IsStartupFastFailError(err) {
			d.endpoint.setCycleError(err)
		}
		return nil, err
	}
	d.endpoint.setCycleError(nil)
	return conn, nil
}

func (d *easyConnectUnderlayDialer) Upstream() any {
	return d.Dialer
}

func (e *Endpoint) readLoop(ctx context.Context) {
	for {
		packetBuffers, err := e.client.ReadDataPackets(ctx)
		if err != nil {
			if E.IsClosedOrCanceled(err) || ctx.Err() != nil {
				return
			}
			e.logger.Error(E.Cause(err, "client terminated"))
			e.setTerminalError(err)
			return
		}
		err = e.device.WriteInboundBuffers(packetBuffers)
		buf.ReleaseMulti(packetBuffers)
		if err != nil {
			err = E.Cause(err, "write packet to device")
			e.logger.Error(err)
			e.setTerminalError(err)
			return
		}
	}
}

func (e *Endpoint) InterfaceUpdated(ctx context.Context) {
	e.client.RestartSession()
}

func (e *Endpoint) OnDemand() bool {
	return e.onDemand
}

func (e *Endpoint) SetKeepIdleConnections(keep bool) {
	if keep {
		e.client.Resume()
		return
	}
	e.client.Suspend()
}

func (e *Endpoint) waitReady(ctx context.Context) error {
	return e.waitReadyMode(ctx, false)
}

func (e *Endpoint) waitReadyForDNS(ctx context.Context) error {
	return e.waitReadyMode(ctx, true)
}

func (e *Endpoint) waitReadyMode(ctx context.Context, requireDNS bool) error {
	if err := e.ensureStarted(ctx); err != nil {
		return err
	}
	if requireDNS {
		if dnsErr := e.state.Load().dnsConfigErr; dnsErr != nil {
			return dnsErr
		}
	}
	if e.readyCondition(requireDNS) {
		e.startup.MarkReady()
		return nil
	}
	if !e.onDemand && e.startup.EverReady() {
		state := e.state.Load()
		clientReady := e.client.Ready()
		if requireDNS {
			if state.dnsConfigErr != nil {
				return state.dnsConfigErr
			}
			if state.started && state.tunnelConfigured && state.dnsConfigured && clientReady {
				return nil
			}
			if !(!state.dnsEverConfigured && state.started && state.tunnelConfigured && !state.dnsConfigured && clientReady) {
				return E.New("endpoint is not ready yet")
			}
		} else {
			if state.started && state.tunnelConfigured && clientReady {
				return nil
			}
			return E.New("endpoint is not ready yet")
		}
	}
	startupDial := !e.startup.InboundReady() || endpoint.IsStartupDialFromContext(ctx)
	applicableCycleError := func(err error) error {
		if err == nil {
			return nil
		}
		if errors.Is(err, endpoint.ErrInteractiveAuthRequired) && !startupDial {
			return nil
		}
		return err
	}
	releaseWait, err := e.startupGraph.BeginWait(ctx, e.startup.Node())
	if err != nil {
		return err
	}
	defer releaseWait()
	if e.onDemand {
		e.client.Resume()
	}
	timeoutCtx, cancelTimeout := context.WithTimeout(ctx, C.TCPTimeout)
	defer cancelTimeout()
	waitCtx, cancelWait := context.WithCancelCause(timeoutCtx)
	defer cancelWait(nil)

	stopWatch := make(chan struct{})
	var watchGroup sync.WaitGroup
	watchGroup.Go(func() {
		for {
			e.statusAccess.Lock()
			statusUpdated := e.statusUpdated
			terminalError := e.terminalError
			cycleError := e.cycleError
			e.statusAccess.Unlock()
			if terminalError != "" {
				cancelWait(E.New(terminalError))
				return
			}
			if requireDNS {
				if dnsErr := e.state.Load().dnsConfigErr; dnsErr != nil {
					cancelWait(dnsErr)
					return
				}
			}
			if cycleErr := applicableCycleError(cycleError); cycleErr != nil && !e.client.Ready() {
				cancelWait(cycleErr)
				return
			}
			select {
			case <-stopWatch:
				return
			case <-waitCtx.Done():
				return
			case <-statusUpdated:
			}
		}
	})
	defer func() {
		close(stopWatch)
		watchGroup.Wait()
	}()

	for {
		if !e.client.Ready() {
			if !e.onDemand && e.startup.EverReady() {
				return E.New("endpoint is not ready yet")
			}
			err = e.client.WaitReady(waitCtx)
			if err != nil {
				if cause := context.Cause(waitCtx); cause != nil && !errors.Is(cause, context.Canceled) {
					return cause
				}
				return err
			}
		}
		e.statusAccess.Lock()
		statusUpdated := e.statusUpdated
		terminalError := e.terminalError
		cycleError := e.cycleError
		e.statusAccess.Unlock()
		if terminalError != "" {
			return E.New(terminalError)
		}
		if requireDNS {
			if dnsErr := e.state.Load().dnsConfigErr; dnsErr != nil {
				return dnsErr
			}
		}
		if cycleErr := applicableCycleError(cycleError); cycleErr != nil && !e.client.Ready() {
			return cycleErr
		}
		if e.readyCondition(requireDNS) {
			e.startup.MarkReady()
			return nil
		}
		select {
		case <-waitCtx.Done():
			if cause := context.Cause(waitCtx); cause != nil && !errors.Is(cause, context.Canceled) {
				return cause
			}
			return waitCtx.Err()
		case <-statusUpdated:
		}
	}
}

func (e *Endpoint) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	return adapter.PreMatchFlow
}

func (e *Endpoint) PortAddresses() (netip.Addr, netip.Addr) {
	if !e.ready() {
		return netip.Addr{}, netip.Addr{}
	}
	return e.device.PortAddresses()
}

func (e *Endpoint) PortMTU() uint32 {
	return e.device.PortMTU()
}

func (e *Endpoint) AttachReturn(returnPath tun.Return) error {
	return e.device.AttachReturn(returnPath)
}

func (e *Endpoint) DetachReturn(returnPath tun.Return) error {
	return e.device.DetachReturn(returnPath)
}

func (e *Endpoint) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	if !e.startup.InboundReady() {
		return tun.FlowVerdict{Action: tun.ActionAccept}
	}
	return judgeEasyConnectFlow(e.router, e.Tag(), e.Type(), e.state.Load().localAddresses, network, source, destination, firstPacket)
}

func (e *Endpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	if !e.startup.InboundReady() {
		return
	}
	e.newDNSPacket(log.ContextWithNewID(e.loopContext), e, payload, source, destination, writer)
}

func (e *Endpoint) ready() bool {
	state := e.state.Load()
	return state.started && state.tunnelConfigured && e.client.Ready()
}

func (e *Endpoint) WritePackets(packets [][]byte) error {
	if e.onDemand {
		e.client.Resume()
	}
	if !e.ready() {
		return E.New("endpoint is not ready yet")
	}
	err := e.client.WriteDataPackets(packets)
	if E.IsMulti(err, easyconnect.ErrDataChannelNotReady) {
		return E.New("endpoint is not ready yet")
	}
	return err
}

func (e *Endpoint) writePacketBuffers(packetBuffers []*buf.Buffer) error {
	if e.onDemand {
		e.client.Resume()
	}
	if !e.ready() {
		buf.ReleaseMulti(packetBuffers)
		return nil
	}
	err := e.client.WriteDataPacketBuffers(packetBuffers)
	if E.IsMulti(err, easyconnect.ErrDataChannelNotReady) {
		return nil
	}
	return err
}

func (e *Endpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !e.startup.InboundReady() {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("EasyConnect inbound is not ready yet"))
		return
	}
	e.newConnection(ctx, e, e.state.Load().localAddresses, conn, source, destination, onClose)
}

func (e *Endpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !e.startup.InboundReady() {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("EasyConnect inbound is not ready yet"))
		return
	}
	e.newPacketConnection(ctx, e, e.state.Load().localAddresses, conn, source, destination, onClose)
}

func (e *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		e.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	readyErr := e.waitReady(ctx)
	if readyErr != nil {
		return nil, readyErr
	}
	if destination.IsDomain() {
		destinationAddresses, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		return N.DialSerial(ctx, e.device, network, destination, destinationAddresses)
	}
	if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	return e.device.DialContext(ctx, network, destination)
}

func (e *Endpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	readyErr := e.waitReady(ctx)
	if readyErr != nil {
		return nil, netip.Addr{}, readyErr
	}
	if destination.IsDomain() {
		destinationAddresses, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, netip.Addr{}, err
		}
		packetConn, destinationAddress, err := N.ListenSerial(ctx, e.device, destination, destinationAddresses)
		if err != nil {
			return nil, netip.Addr{}, err
		}
		return iponly.NewPacketConn(e.logger, packetConn), destinationAddress, nil
	}
	packetConn, err := e.device.ListenPacket(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if destination.IsIP() {
		return iponly.NewPacketConn(e.logger, packetConn), destination.Addr, nil
	}
	return iponly.NewPacketConn(e.logger, packetConn), netip.Addr{}, nil
}

func (e *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, destinationAddress, err := e.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if destinationAddress.IsValid() && destination != M.SocksaddrFrom(destinationAddress, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), M.SocksaddrFrom(destinationAddress, destination.Port), destination), nil
	}
	return packetConn, nil
}

func (e *Endpoint) PreferredDomain(metadata *adapter.InboundContext, domain string) bool {
	if !e.ready() {
		return false
	}
	canonicalDomain := canonicalEasyConnectDomain(domain)
	return easyConnectDomainMatchesAny(canonicalDomain, e.state.Load().preferredDomains)
}

func (e *Endpoint) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	if !e.ready() {
		return false
	}
	routeSet := e.state.Load().routeSet
	return routeSet != nil && routeSet.Contains(address)
}
