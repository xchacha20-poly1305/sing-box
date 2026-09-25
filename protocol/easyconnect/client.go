package easyconnect

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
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
	_ adapter.OnDemandActivityHolder      = (*Endpoint)(nil)
	_ adapter.LocalAddressEndpoint        = (*Endpoint)(nil)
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
	system             bool
	onDemand           bool
	onDemandCtrl       *endpoint.OnDemandController
	startup            *endpoint.StartupCoordinator
	startupGraph       *endpoint.StartupGraph
	server             string
	stateAccess        sync.Mutex
	state              atomic.Pointer[clientState]
	localAddressGen    atomic.Uint64
	dnsTransportAccess sync.Mutex
	dnsTransport       *DNSTransport
	deviceStarted      bool
	statusAccess       sync.Mutex
	statusUpdated      chan struct{}
	terminalError      string
	cycleError         error
}

type clientState struct {
	started              bool
	tunnelConfigured     bool
	localAddressesActive bool
	dnsConfigured        bool
	dnsEverConfigured    bool
	dnsConfigErr         error
	localAddresses       []netip.Prefix
	localAddressSnapshot adapter.EndpointLocalAddresses
	routeSet             *netipx.IPSet
	preferredDomains     map[string]bool
	configuration        easyconnecttransport.Configuration
	tunnelInfo           adapter.VPNTunnelInfo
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
		system:        options.System,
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
	easyConnectEndpoint.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        options.OnDemand,
		ResumeOnPacket: true,
		Suspend: func() bool {
			easyConnectEndpoint.invalidateLocalAddresses()
			easyConnectEndpoint.client.Suspend()
			return true
		},
		Resume: func() {
			easyConnectEndpoint.client.Resume()
		},
		OnPolicy: easyConnectEndpoint.onKeepIdlePolicyChanged,
	})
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

func (e *Endpoint) beginLocalAddressReconfigurationLocked(previousState *clientState, reason easyconnect.TunnelEventReason, addresses []netip.Prefix) (sameAddresses bool, generation uint64) {
	sameAddresses = previousState.localAddressesActive &&
		previousState.localAddressSnapshot.Generation != 0 &&
		reason != easyconnect.TunnelEventInitial &&
		reason != easyconnect.TunnelEventReestablishment &&
		slices.Equal(previousState.localAddresses, addresses)
	generation = previousState.localAddressSnapshot.Generation
	if !sameAddresses {
		generation = e.localAddressGen.Add(1)
	}
	return sameAddresses, generation
}

func (e *Endpoint) handleTunnelDisconnect() {
	defer e.notifyStatusUpdated()
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	previousState := e.state.Load()
	if previousState.localAddressesActive || previousState.tunnelConfigured {
		e.localAddressGen.Add(1)
	}
	e.updateState(func(state *clientState) {
		state.tunnelConfigured = false
		state.localAddressesActive = false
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
	previousState := e.state.Load()
	sameAddresses, generation := e.beginLocalAddressReconfigurationLocked(previousState, event.Reason, configuration.Addresses)
	e.updateState(func(state *clientState) {
		state.tunnelConfigured = false
		if !sameAddresses {
			state.localAddressesActive = false
		}
		state.dnsConfigured = false
		state.dnsConfigErr = nil
	})
	routeSet, err := buildIPSet(configuration.Routes)
	if err != nil {
		e.updateState(func(state *clientState) {
			state.localAddressesActive = false
		})
		return E.Cause(err, "build route set")
	}
	err = e.device.UpdateConfiguration(device.Configuration{
		MTU:     configuration.MTU,
		Address: configuration.Addresses,
	})
	if err != nil {
		e.updateState(func(state *clientState) {
			state.localAddressesActive = false
		})
		return E.Cause(err, "update device configuration")
	}
	if !e.deviceStarted {
		err = e.device.Start()
		if err != nil {
			e.updateState(func(state *clientState) {
				state.localAddressesActive = false
			})
			return E.Cause(err, "start device")
		}
		e.deviceStarted = true
	}
	preferredDomains := buildPreferredDomains(configuration)
	connectedSince := time.Now()
	tunnelInfo := adapter.VPNTunnelInfo{
		Server:         e.server,
		DNS:            configuration.DNS,
		MTU:            configuration.MTU,
		ConnectedSince: connectedSince,
	}
	tunnelInfo.SetAddresses(configuration.Addresses)
	e.updateState(func(state *clientState) {
		state.tunnelConfigured = true
		state.localAddressesActive = len(configuration.Addresses) > 0
		state.localAddresses = configuration.Addresses
		state.localAddressSnapshot = endpoint.BuildLocalAddressesWithGeneration(configuration.Addresses, e.system, generation)
		state.routeSet = routeSet
		state.preferredDomains = preferredDomains
		state.configuration = configuration
		state.tunnelInfo = tunnelInfo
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
		scope.Add(e.onDemandCtrl.Close)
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
				state.localAddressesActive = false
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
	if !d.endpoint.clientReady() {
		d.endpoint.invalidateLocalAddresses()
	}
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

func (e *Endpoint) clientReady() bool {
	return e.client != nil && e.client.Ready()
}

func (e *Endpoint) invalidateLocalAddresses() {
	e.stateAccess.Lock()
	state := e.state.Load()
	if state.localAddressesActive || state.tunnelConfigured {
		e.localAddressGen.Add(1)
		e.updateState(func(state *clientState) {
			state.tunnelConfigured = false
			state.localAddressesActive = false
			state.dnsConfigured = false
			state.dnsConfigErr = nil
		})
	}
	e.stateAccess.Unlock()
}

func (e *Endpoint) InterfaceUpdated(ctx context.Context) {
	e.invalidateLocalAddresses()
	e.client.RestartSession()
}

func (e *Endpoint) OnDemand() bool {
	return e.onDemand
}

func (e *Endpoint) SetKeepIdleConnections(keep bool) {
	e.onDemandCtrl.SetKeepIdleConnections(keep)
}

func (e *Endpoint) AcquireOnDemandActivity(ctx context.Context) (func(), error) {
	return e.onDemandCtrl.Acquire(ctx)
}

func (e *Endpoint) HoldOnDemandActivity() func() {
	return e.onDemandCtrl.Hold()
}

func (e *Endpoint) onKeepIdlePolicyChanged(keep bool) {
	e.dnsTransportAccess.Lock()
	dnsTransport := e.dnsTransport
	e.dnsTransportAccess.Unlock()
	if dnsTransport != nil {
		dnsTransport.syncKeepIdleConnections()
	}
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
	if destination.IsValid() && (!e.ready() || !e.clientReady()) {
		if e.LocalAddresses().Contains(destination) {
			return adapter.PreMatchLocal
		}
		if network == N.NetworkICMP {
			if e.onDemand && e.onDemandCtrl != nil && !e.clientReady() {
				e.onDemandCtrl.TouchPacket(true)
			}
			return adapter.PreMatchDrop
		}
		return adapter.PreMatchContinue
	}
	return adapter.PreMatchFlow
}

func (e *Endpoint) LocalAddresses() adapter.EndpointLocalAddresses {
	state := e.state.Load()
	if !state.started || !state.localAddressesActive {
		return adapter.EndpointLocalAddresses{}
	}
	if !e.clientReady() {
		return adapter.EndpointLocalAddresses{}
	}
	return state.localAddressSnapshot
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
		e.onDemandCtrl.TouchPacket(!e.client.Ready())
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
		ready := e.client.Ready()
		if e.system || !ready {
			e.onDemandCtrl.TouchPacket(!ready)
		}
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
	if err := endpoint.CheckDirectSelf(ctx, e.startup.Node()); err != nil {
		return nil, err
	}
	if conn, handled, err := endpoint.TryLocalDial(ctx, e.loopContext, e, network, destination); handled {
		return conn, err
	}
	release, err := e.onDemandCtrl.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	conn, isLocal, err := e.dialContext(ctx, network, destination)
	if err != nil {
		release()
		return nil, err
	}
	if isLocal {
		release()
		return conn, nil
	}
	return e.onDemandCtrl.WrapConn(conn, release), nil
}

func (e *Endpoint) dialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, bool, error) {
	readyErr := e.waitReady(ctx)
	if readyErr != nil {
		return nil, false, readyErr
	}
	localDialer := endpoint.NewLocalAwareDialer(e.loopContext, e, e.device)
	if destination.IsDomain() {
		destinationAddresses, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, false, err
		}
		conn, err := N.DialSerial(ctx, localDialer, network, destination, destinationAddresses)
		return conn, err == nil && localDialer.UsedLocal(), err
	}
	if !destination.Addr.IsValid() {
		return nil, false, E.New("invalid destination: ", destination)
	}
	conn, err := localDialer.DialContext(ctx, network, destination)
	return conn, err == nil && localDialer.UsedLocal(), err
}

func (e *Endpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if err := endpoint.CheckDirectSelf(ctx, e.startup.Node()); err != nil {
		return nil, netip.Addr{}, err
	}
	if packetConn, destinationAddress, handled, err := endpoint.TryLocalListenPacket(ctx, e.loopContext, e, destination); handled {
		return packetConn, destinationAddress, err
	}
	release, err := e.onDemandCtrl.Acquire(ctx)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	packetConn, destinationAddress, isLocal, err := e.listenPacketWithDestination(ctx, destination)
	if err != nil {
		release()
		return nil, netip.Addr{}, err
	}
	if isLocal {
		release()
		return packetConn, destinationAddress, nil
	}
	return e.onDemandCtrl.WrapPacketConn(packetConn, release), destinationAddress, nil
}

func (e *Endpoint) listenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, bool, error) {
	readyErr := e.waitReady(ctx)
	if readyErr != nil {
		return nil, netip.Addr{}, false, readyErr
	}
	localDialer := endpoint.NewLocalAwareDialer(e.loopContext, e, e.device)
	if destination.IsDomain() {
		destinationAddresses, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, netip.Addr{}, false, err
		}
		packetConn, destinationAddress, err := N.ListenSerial(ctx, localDialer, destination, destinationAddresses)
		if err != nil {
			return nil, netip.Addr{}, false, err
		}
		if localDialer.UsedLocal() {
			return packetConn, destinationAddress, true, nil
		}
		return endpoint.WrapRemotePacketConn(e.logger, e, packetConn), destinationAddress, false, nil
	}
	packetConn, err := localDialer.ListenPacket(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, false, err
	}
	if localDialer.UsedLocal() {
		return packetConn, destination.Addr.Unmap(), true, nil
	}
	if destination.IsIP() {
		return endpoint.WrapRemotePacketConn(e.logger, e, packetConn), destination.Addr, false, nil
	}
	return endpoint.WrapRemotePacketConn(e.logger, e, packetConn), netip.Addr{}, false, nil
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
