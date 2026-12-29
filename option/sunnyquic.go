package option

import (
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/json/badoption"
)

type SunnyQUICExtraPathOptions struct {
	ServerOptions
	BindInterface    string          `json:"bind_interface,omitempty"`
	Inet4BindAddress *badoption.Addr `json:"inet4_bind_address,omitempty"`
	Inet6BindAddress *badoption.Addr `json:"inet6_bind_address,omitempty"`
}

type SunnyQUICOutboundOptions struct {
	DialerOptions
	ServerOptions
	OutboundTLSOptionsContainer
	ShadowQUICCommonOptions
	Username      string                      `json:"username,omitempty"`
	Password      string                      `json:"password,omitempty"`
	UDPOverStream bool                        `json:"udp_over_stream,omitempty"`
	ExtraPaths    []SunnyQUICExtraPathOptions `json:"extra_paths,omitempty"`
	MaxPaths      uint32                      `json:"max_paths,omitempty"`
}

type SunnyQUICInboundOptions struct {
	ListenOptions
	InboundTLSOptionsContainer
	ShadowQUICCommonOptions
	Users       []auth.User        `json:"users,omitempty"`
	MaxPaths    uint32             `json:"max_paths,omitempty"`
	AuthTimeout badoption.Duration `json:"auth_timeout,omitempty"`
}
