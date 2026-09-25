package easyconnect

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	easyconnecttransport "github.com/sagernet/sing-box/transport/easyconnect"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

func RegisterDNSTransport(registry *dns.TransportRegistry) {
	dns.RegisterTransport[option.EasyConnectDNSServerOptions](registry, C.DNSTypeEasyConnect, NewDNSTransport)
}

type DNSTransport struct {
	dns.TransportAdapter
	ctx                    context.Context
	logger                 logger.ContextLogger
	endpointTag            string
	acceptDefaultResolvers bool
	acceptSearchDomain     bool
	outboundManager        adapter.OutboundManager
	endpoint               *Endpoint
	dialer                 N.Dialer
	policyAccess           sync.Mutex
	access                 sync.RWMutex
	closed                 bool
	hosts                  map[string][]netip.Addr
	routes                 []easyConnectDNSRoute
	searchDomains          []string
	serverAddresses        []netip.Addr
	defaultResolvers       []adapter.DNSTransport
	resolverScope          *adapter.Scope
}

type easyConnectDNSRoute struct {
	domain    string
	resolvers []adapter.DNSTransport
}

func NewDNSTransport(ctx context.Context, logger log.ContextLogger, tag string, options option.EasyConnectDNSServerOptions) (adapter.DNSTransport, error) {
	if options.Endpoint == "" {
		return nil, E.New("missing endpoint tag")
	}
	return &DNSTransport{
		TransportAdapter:       dns.NewTransportAdapter(C.DNSTypeEasyConnect, tag, nil),
		ctx:                    ctx,
		logger:                 logger,
		endpointTag:            options.Endpoint,
		acceptDefaultResolvers: options.AcceptDefaultResolvers,
		acceptSearchDomain:     options.AcceptSearchDomain,
		outboundManager:        service.FromContext[adapter.OutboundManager](ctx),
	}, nil
}

func (t *DNSTransport) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	rawEndpoint, loaded := t.outboundManager.Outbound(t.endpointTag)
	if !loaded {
		return E.New("endpoint not found: ", t.endpointTag)
	}
	easyConnectEndpoint, isEasyConnect := rawEndpoint.(*Endpoint)
	if !isEasyConnect {
		return E.New("endpoint is not EasyConnect: ", t.endpointTag)
	}
	scope.Add(func() error {
		t.access.Lock()
		resolverScope := t.resolverScope
		t.closed = true
		t.hosts = nil
		t.routes = nil
		t.searchDomains = nil
		t.serverAddresses = nil
		t.defaultResolvers = nil
		t.resolverScope = nil
		t.access.Unlock()
		if resolverScope != nil {
			return resolverScope.Close()
		}
		return nil
	})
	easyConnectEndpoint.dnsTransportAccess.Lock()
	if easyConnectEndpoint.dnsTransport != nil && easyConnectEndpoint.dnsTransport.Tag() != t.Tag() {
		easyConnectEndpoint.dnsTransportAccess.Unlock()
		return E.New("only one DNS server is allowed for an endpoint")
	}
	easyConnectEndpoint.dnsTransport = t
	scope.Add(func() error {
		easyConnectEndpoint.dnsTransportAccess.Lock()
		if easyConnectEndpoint.dnsTransport == t {
			easyConnectEndpoint.dnsTransport = nil
		}
		easyConnectEndpoint.dnsTransportAccess.Unlock()
		return nil
	})
	t.endpoint = easyConnectEndpoint
	t.dialer = easyConnectEndpoint
	if easyConnectEndpoint.ready() {
		_ = t.updateConfiguration(easyConnectEndpoint.state.Load().configuration)
	}
	easyConnectEndpoint.dnsTransportAccess.Unlock()
	return nil
}

func (t *DNSTransport) updateConfiguration(configuration easyconnecttransport.Configuration) error {
	resolverByAddress := make(map[netip.Addr]adapter.DNSTransport)
	var serverAddresses []netip.Addr
	resolverFor := func(address netip.Addr) adapter.DNSTransport {
		if !address.IsValid() {
			return nil
		}
		resolver, loaded := resolverByAddress[address]
		if loaded {
			return resolver
		}
		serverAddresses = append(serverAddresses, address)
		resolver = transport.NewUDPRaw(
			t.logger,
			dns.NewTransportAdapter(C.DNSTypeUDP, t.Tag()+"/"+address.String(), nil),
			t.dialer,
			M.SocksaddrFrom(address, 53),
		)
		resolverByAddress[address] = resolver
		return resolver
	}
	resolversFor := func(addresses []netip.Addr) []adapter.DNSTransport {
		resolvers := make([]adapter.DNSTransport, 0, len(addresses))
		resolverSet := make(map[adapter.DNSTransport]bool)
		for _, address := range addresses {
			resolver := resolverFor(address)
			if resolver != nil && !resolverSet[resolver] {
				resolverSet[resolver] = true
				resolvers = append(resolvers, resolver)
			}
		}
		return resolvers
	}
	defaultResolvers := resolversFor(configuration.DNS)
	hosts := make(map[string][]netip.Addr, len(configuration.Hosts))
	for _, host := range configuration.Hosts {
		canonicalDomain := canonicalEasyConnectDomain(host.Domain)
		if canonicalDomain == "" || len(host.Addresses) == 0 {
			continue
		}
		hosts[mDNS.CanonicalName(canonicalDomain)] = host.Addresses
	}
	routes := make([]easyConnectDNSRoute, 0, len(configuration.SearchDomains))
	routeIndex := make(map[string]int)
	for _, domain := range configuration.SearchDomains {
		canonicalDomain := canonicalEasyConnectDomain(domain)
		if canonicalDomain != "" {
			fqdn := mDNS.Fqdn(canonicalDomain)
			_, loaded := routeIndex[fqdn]
			if !loaded {
				routeIndex[fqdn] = len(routes)
				routes = append(routes, easyConnectDNSRoute{domain: fqdn, resolvers: defaultResolvers})
			}
		}
	}
	searchDomains := make([]string, 0, len(configuration.SearchDomains))
	searchDomainSet := make(map[string]bool)
	for _, domain := range configuration.SearchDomains {
		canonicalDomain := canonicalEasyConnectDomain(domain)
		if canonicalDomain != "" {
			fqdn := mDNS.Fqdn(canonicalDomain)
			if !searchDomainSet[fqdn] {
				searchDomainSet[fqdn] = true
				searchDomains = append(searchDomains, fqdn)
			}
		}
	}
	if !t.acceptDefaultResolvers {
		defaultResolvers = nil
	}

	resolverScope := adapter.NewScope(t.ctx, t.logger)
	for _, resolver := range resolverByAddress {
		err := resolver.Start(adapter.StartStateStart, resolverScope)
		if err != nil {
			resolverScope.Close()
			t.logger.Error(E.Cause(err, "start DNS resolver"))
			return E.Cause(err, "start DNS resolver")
		}
	}
	t.access.Lock()
	if t.closed {
		t.access.Unlock()
		resolverScope.Close()
		return net.ErrClosed
	}
	oldResolverScope := t.resolverScope
	t.hosts = hosts
	t.routes = routes
	t.searchDomains = searchDomains
	t.serverAddresses = serverAddresses
	t.defaultResolvers = defaultResolvers
	t.resolverScope = resolverScope
	t.access.Unlock()
	t.syncKeepIdleConnections()
	if oldResolverScope != nil {
		oldResolverScope.Close()
	}
	switch {
	case len(hosts) > 0 || len(resolverByAddress) > 0:
		t.logger.Info("updated ", len(hosts), " hosts, ", len(routes), " DNS routes and ", len(resolverByAddress), " resolvers")
	default:
		t.logger.Info("cleared DNS configuration")
	}
	return nil
}

func (t *DNSTransport) Reset() {
	t.access.RLock()
	resolvers := t.collectResolversLocked()
	t.access.RUnlock()
	for _, resolver := range resolvers {
		resolver.Reset()
	}
}

func (t *DNSTransport) syncKeepIdleConnections() {
	t.policyAccess.Lock()
	defer t.policyAccess.Unlock()
	if t.endpoint == nil || !t.endpoint.onDemand {
		return
	}
	keep := t.endpoint.onDemandCtrl.KeepIdle()
	t.access.RLock()
	resolvers := t.collectResolversLocked()
	t.access.RUnlock()
	for _, resolver := range resolvers {
		if keeper, ok := resolver.(adapter.IdleConnectionKeeper); ok {
			keeper.SetKeepIdleConnections(keep)
		}
	}
}

func (t *DNSTransport) ServerAddresses() []netip.Addr {
	t.access.RLock()
	defer t.access.RUnlock()
	return t.serverAddresses
}

func (t *DNSTransport) SearchDomains() []string {
	t.access.RLock()
	defer t.access.RUnlock()
	return t.searchDomains
}

func (t *DNSTransport) PreferredDomain(domain string) bool {
	canonicalDomain := mDNS.CanonicalName(canonicalEasyConnectDomain(domain))
	t.access.RLock()
	_, hostsLoaded := t.hosts[canonicalDomain]
	routes := t.routes
	t.access.RUnlock()
	if hostsLoaded {
		return true
	}
	for _, route := range routes {
		if mDNS.IsSubDomain(route.domain, canonicalDomain) {
			return true
		}
	}
	return false
}

func (t *DNSTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	done := make(chan struct{})
	var response *mDNS.Msg
	var err error
	t.ExchangeAsync(ctx, message, func(callbackResponse *mDNS.Msg, callbackErr error) {
		response = callbackResponse
		err = callbackErr
		close(done)
	})
	<-done
	return response, err
}

func (t *DNSTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	if len(message.Question) != 1 {
		callback(nil, os.ErrInvalid)
		return
	}
	if t.endpoint != nil && t.endpoint.onDemand {
		release, ok := t.endpoint.onDemandCtrl.TryAcquire()
		if !ok || !t.endpoint.readyForDNS() || !t.endpoint.client.Ready() {
			go func() {
				if !ok {
					var acquireErr error
					release, acquireErr = t.endpoint.onDemandCtrl.Acquire(ctx)
					if acquireErr != nil {
						callback(nil, acquireErr)
						return
					}
				}
				if !t.endpoint.readyForDNS() || !t.endpoint.client.Ready() {
					if err := t.endpoint.waitReadyForDNS(ctx); err != nil {
						release()
						callback(nil, err)
						return
					}
				}
				t.exchangeReadyAsync(ctx, message, func(response *mDNS.Msg, err error) {
					release()
					callback(response, err)
				})
			}()
			return
		}
		t.exchangeReadyAsync(ctx, message, func(response *mDNS.Msg, err error) {
			release()
			callback(response, err)
		})
		return
	}
	if t.endpoint != nil && !t.endpoint.readyForDNS() {
		go func() {
			if err := t.endpoint.waitReadyForDNS(ctx); err != nil {
				callback(nil, err)
				return
			}
			t.exchangeReadyAsync(ctx, message, callback)
		}()
		return
	}
	t.exchangeReadyAsync(ctx, message, callback)
}

func (t *DNSTransport) exchangeReadyAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	t.access.RLock()
	searchDomains := append([]string(nil), t.searchDomains...)
	t.access.RUnlock()
	if t.acceptSearchDomain && len(searchDomains) > 0 && mDNS.CountLabel(message.Question[0].Name) == 1 {
		t.exchangeWithSearchDomains(ctx, message, searchDomains, callback)
		return
	}
	t.exchangeOnce(ctx, message, callback)
}

func (t *DNSTransport) exchangeWithSearchDomains(ctx context.Context, message *mDNS.Msg, searchDomains []string, callback func(response *mDNS.Msg, err error)) {
	originalQuestion := message.Question[0]
	singleLabel := strings.TrimSuffix(originalQuestion.Name, ".")
	exchangers := make([]transport.AsyncExchanger, 0, len(searchDomains)+1)
	for _, searchDomain := range searchDomains {
		expandedName := singleLabel + "." + searchDomain
		exchangers = append(exchangers, func(exchangeCtx context.Context, exchangeCallback func(response *mDNS.Msg, err error)) {
			question := originalQuestion
			question.Name = expandedName
			rewritten := *message
			rewritten.Question = []mDNS.Question{question}
			t.exchangeOnce(exchangeCtx, &rewritten, func(response *mDNS.Msg, err error) {
				if err == nil {
					restoreEasyConnectDNSQuestion(response, expandedName, originalQuestion)
				}
				exchangeCallback(response, err)
			})
		})
	}
	exchangers = append(exchangers, func(exchangeCtx context.Context, exchangeCallback func(response *mDNS.Msg, err error)) {
		t.exchangeOnce(exchangeCtx, message, exchangeCallback)
	})
	transport.ExchangeSequential(ctx, exchangers, func(response *mDNS.Msg, err error) bool {
		return err == nil && response.Rcode != mDNS.RcodeNameError
	}, callback)
}

func restoreEasyConnectDNSQuestion(response *mDNS.Msg, expandedName string, originalQuestion mDNS.Question) {
	response.Question = []mDNS.Question{originalQuestion}
	for _, record := range response.Answer {
		if strings.EqualFold(record.Header().Name, expandedName) {
			record.Header().Name = originalQuestion.Name
		}
	}
}

func (t *DNSTransport) exchangeOnce(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	question := message.Question[0]
	t.access.RLock()
	addresses, hostsLoaded := t.hosts[mDNS.CanonicalName(question.Name)]
	routes := t.routes
	defaultResolvers := t.defaultResolvers
	t.access.RUnlock()
	if hostsLoaded {
		switch question.Qtype {
		case mDNS.TypeA, mDNS.TypeAAAA:
			callback(dns.FixedResponse(message.Id, question, addresses, C.DefaultDNSTTL), nil)
		default:
			callback(dns.FixedResponseStatus(message, mDNS.RcodeSuccess), nil)
		}
		return
	}
	var matchedResolvers []adapter.DNSTransport
	matchedDomainLength := -1
	for _, route := range routes {
		if len(route.domain) > matchedDomainLength && mDNS.IsSubDomain(route.domain, question.Name) {
			matchedDomainLength = len(route.domain)
			matchedResolvers = route.resolvers
		}
	}
	if matchedDomainLength != -1 {
		if len(matchedResolvers) == 0 {
			callback(nil, dns.RcodeNameError)
			return
		}
		transport.ExchangeSequential(ctx, easyConnectDNSExchangers(matchedResolvers, message), nil, callback)
		return
	}
	if len(defaultResolvers) == 0 {
		callback(nil, dns.RcodeNameError)
		return
	}
	transport.ExchangeSequential(ctx, easyConnectDNSExchangers(defaultResolvers, message), nil, callback)
}

func easyConnectDNSExchangers(resolvers []adapter.DNSTransport, message *mDNS.Msg) []transport.AsyncExchanger {
	return common.Map(resolvers, func(resolver adapter.DNSTransport) transport.AsyncExchanger {
		return func(ctx context.Context, callback func(response *mDNS.Msg, err error)) {
			resolver.ExchangeAsync(ctx, message, callback)
		}
	})
}

func (t *DNSTransport) collectResolversLocked() []adapter.DNSTransport {
	resolverSet := make(map[adapter.DNSTransport]bool)
	for _, route := range t.routes {
		for _, resolver := range route.resolvers {
			resolverSet[resolver] = true
		}
	}
	for _, resolver := range t.defaultResolvers {
		resolverSet[resolver] = true
	}
	resolvers := make([]adapter.DNSTransport, 0, len(resolverSet))
	for resolver := range resolverSet {
		resolvers = append(resolvers, resolver)
	}
	return resolvers
}

var (
	_ adapter.DNSTransportWithPreferredDomain = (*DNSTransport)(nil)
	_ adapter.DNSTransportWithConfiguration   = (*DNSTransport)(nil)
)
