package sunnyquic

import (
	"github.com/sagernet/sing-box/common/udpgso"
	"github.com/sagernet/sing-box/option"
	qtls "github.com/sagernet/sing-quic"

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
