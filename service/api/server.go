package api

import (
	"context"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	boxService "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/common/badhttp"
	"github.com/sagernet/sing-box/common/doh"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/daemon"
	"github.com/sagernet/sing-box/experimental/observability"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
	"github.com/sagernet/sing/service"

	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	reflectionpb "google.golang.org/grpc/reflection/grpc_reflection_v1"
	reflectionalphapb "google.golang.org/grpc/reflection/grpc_reflection_v1alpha"
)

const observabilityRoutePrefix = "/observability/v1"

func RegisterService(registry *boxService.Registry) {
	boxService.Register[option.APIServiceOptions](registry, C.TypeAPI, NewService)
}

type Service struct {
	boxService.Adapter
	logger    log.ContextLogger
	options   option.APIServiceOptions
	listener  *listener.Listener
	tlsConfig tls.ServerConfig
	dashboard *dashboard
	dohPath   string
	doh       http.Handler
}

func NewService(ctx context.Context, logger log.ContextLogger, tag string, options option.APIServiceOptions) (adapter.Service, error) {
	s := &Service{
		Adapter: boxService.NewAdapter(C.TypeAPI, tag),
		logger:  logger,
		options: options,
		listener: listener.New(listener.Options{
			Context: ctx,
			Logger:  logger,
			Network: []string{N.NetworkTCP},
			Listen:  options.ListenOptions,
		}),
	}
	if options.DNS != nil && options.DNS.Enabled {
		path, err := doh.ResolvePath(options.DNS.Path)
		if err != nil {
			return nil, err
		}
		for _, subtree := range []string{
			strings.TrimSuffix(dashboardRoutePrefix, "/"),
			observabilityRoutePrefix,
			"/" + daemon.StartedService_ServiceDesc.ServiceName,
			"/" + healthpb.Health_ServiceDesc.ServiceName,
			"/" + reflectionpb.ServerReflection_ServiceDesc.ServiceName,
			"/" + reflectionalphapb.ServerReflection_ServiceDesc.ServiceName,
		} {
			if err := doh.CheckPathConflict(path, subtree); err != nil {
				return nil, err
			}
		}
		s.dohPath = path
		s.doh = authenticateHTTP(options.Secret, doh.NewHandler(service.FromContext[adapter.DNSRouter](ctx), path, tag, C.TypeAPI))
	}
	if options.TLS != nil {
		tlsConfig, err := tls.NewServer(ctx, logger, common.PtrValueOrDefault(options.TLS))
		if err != nil {
			return nil, err
		}
		s.tlsConfig = tlsConfig
	}
	if options.Dashboard != nil && options.Dashboard.Enabled {
		if client := options.Dashboard.HTTPClient; client != nil {
			err := adapter.BindOutboundReference(ctx, client.Detour, nil)
			if err != nil {
				return nil, err
			}
		}
		s.dashboard = newDashboard(ctx, logger, *options.Dashboard)
	}
	return s, nil
}

func (s *Service) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStarted {
		return nil
	}
	ctx := scope.Context()
	startedService := daemon.NewAttachedService(ctx)
	scope.Add(func() error {
		startedService.Close()
		return nil
	})
	grpcServer := daemon.NewServer(startedService, s.options.Secret)
	scope.Add(func() error {
		grpcServer.Stop()
		return nil
	})
	var observabilityHandler http.Handler
	if observabilityService := service.FromContext[observability.Service](ctx); observabilityService != nil {
		observabilityHandler = authenticateHTTP(s.options.Secret, http.StripPrefix(observabilityRoutePrefix, observabilityService.Handler()))
	}
	if s.dashboard != nil {
		err := s.dashboard.start(ctx)
		if err != nil {
			return E.Cause(err, "start dashboard")
		}
		scope.Add(s.dashboard.close)
	}
	httpServer := &http.Server{
		Handler: newHTTPHandler(s.logger, grpcServer, s.options, s.dashboard, observabilityHandler, s.dohPath, s.doh),
		BaseContext: func(net.Listener) context.Context {
			return ctx
		},
	}
	badhttp.ConfigureHTTP2(httpServer)
	if s.tlsConfig != nil {
		err := s.tlsConfig.Start()
		if err != nil {
			return E.Cause(err, "create TLS config")
		}
		scope.Add(s.tlsConfig.Close)
		if !slices.Contains(s.tlsConfig.NextProtos(), "h2") {
			s.tlsConfig.SetNextProtos(append([]string{"h2"}, s.tlsConfig.NextProtos()...))
		}
		if !slices.Contains(s.tlsConfig.NextProtos(), "http/1.1") {
			s.tlsConfig.SetNextProtos(append(s.tlsConfig.NextProtos(), "http/1.1"))
		}
	}
	tcpListener, err := s.listener.ListenTCP()
	if err != nil {
		return err
	}
	scope.Add(s.listener.Close)
	if s.tlsConfig != nil {
		tcpListener = aTLS.NewListener(tcpListener, s.tlsConfig)
	}
	scope.Add(httpServer.Close)
	go func() {
		serveErr := httpServer.Serve(tcpListener)
		if serveErr != nil && ctx.Err() == nil {
			s.logger.Error("serve error: ", serveErr)
		}
	}()
	return nil
}

func authenticateHTTP(secret string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if secret == "" || request.Header.Get("Authorization") == "Bearer "+secret {
			next.ServeHTTP(writer, request)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(http.StatusUnauthorized)
		_, _ = writer.Write([]byte("{\"error\":{\"code\":\"unauthorized\",\"message\":\"unauthorized\"}}\n"))
	})
}
