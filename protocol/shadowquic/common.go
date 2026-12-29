//go:build with_utls

package shadowquic

import (
	"context"
	"strings"

	"github.com/sagernet/sing-box/common/udpgso"
	"github.com/sagernet/sing-box/option"
	qtls "github.com/sagernet/sing-quic"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service/filemanager"

	"github.com/xchacha20-poly1305/sing-shadowquic"
)

func quicOptions(o option.QUICOptions, gso *bool) qtls.QUICOptions {
	return qtls.QUICOptions{
		DisableGSO:              udpgso.Disabled(gso),
		IdleTimeout:             o.IdleTimeout.Build(),
		KeepAlivePeriod:         o.KeepAlivePeriod.Build(),
		StreamReceiveWindow:     o.StreamReceiveWindow.Value(),
		ConnectionReceiveWindow: o.ConnectionReceiveWindow.Value(),
		MaxConcurrentStreams:    o.MaxConcurrentStreams,
		InitialPacketSize:       o.InitialPacketSize,
		DisablePathMTUDiscovery: o.DisablePathMTUDiscovery,
	}
}

func brutalOptions(o *option.ShadowQUICBrutalOptions) *shadowquic.BrutalOptions {
	return (*shadowquic.BrutalOptions)(o)
}

func buildFECDirectionOptions(options *option.ShadowQUICFECDirectionOptions) *shadowquic.FECDirectionOptions {
	if options == nil {
		return nil
	}
	result := &shadowquic.FECDirectionOptions{
		Enable:     options.Enable,
		Initial:    options.Initial,
		Adaptive:   options.Adaptive,
		N:          options.N,
		K:          options.K,
		Redundancy: options.Redundancy,
	}
	if options.FlushTimeout != nil {
		result.FlushTimeout = new(options.FlushTimeout.Build())
	}
	return result
}

func readPEM(ctx context.Context, inline []string, path string) ([]byte, error) {
	if len(inline) > 0 {
		if path != "" {
			return nil, E.New("cannot combine inline PEM and file path")
		}
		return []byte(strings.Join(inline, "\n")), nil
	}
	if path == "" {
		return nil, nil
	}
	return filemanager.ReadFile(ctx, path)
}

func fecOptions(fec *option.ShadowQUICFECOptions) *shadowquic.FECOptions {
	if fec == nil {
		return nil
	}
	return &shadowquic.FECOptions{TX: buildFECDirectionOptions(fec.TX), RX: buildFECDirectionOptions(fec.RX)}
}
