package option

import (
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/json/badoption"
)

type ShadowQUICBrutalOptions struct {
	Bandwidth      uint64  `json:"bandwidth,omitempty"`
	MinWindow      uint64  `json:"min_window,omitempty"`
	CWNDGain       float64 `json:"cwnd_gain,omitempty"`
	MinACKRate     float64 `json:"min_ack_rate,omitempty"`
	MinSampleCount uint64  `json:"min_sample_count,omitempty"`
	ACKCompensate  bool    `json:"ack_compensate,omitempty"`
}

type ShadowQUICFECOptions struct {
	TX *ShadowQUICFECDirectionOptions `json:"tx,omitempty"`
	RX *ShadowQUICFECDirectionOptions `json:"rx,omitempty"`
}

type ShadowQUICFECDirectionOptions struct {
	Enable       *bool               `json:"enable,omitempty"`
	Initial      bool                `json:"initial,omitempty"`
	Adaptive     bool                `json:"adaptive,omitempty"`
	N            *uint8              `json:"n,omitempty"`
	K            *uint8              `json:"k,omitempty"`
	Redundancy   *float64            `json:"redundancy,omitempty"`
	FlushTimeout *badoption.Duration `json:"flush_timeout,omitempty"`
}

type ShadowQUICCommonOptions struct {
	QUICOptions
	CongestionControl string                   `json:"congestion_control,omitempty" enum:"bbr,cubic,new_reno,new-reno,brutal"`
	Brutal            *ShadowQUICBrutalOptions `json:"brutal,omitempty"`
	ZeroRTTHandshake  bool                     `json:"zero_rtt_handshake,omitempty"`
	MinPacketSize     uint16                   `json:"min_packet_size,omitempty"`
}

type ShadowQUICOptions struct {
	ShadowQUICCommonOptions
	FEC                         *ShadowQUICFECOptions `json:"fec,omitempty"`
	EnableMTUBlackHoleDetection bool                  `json:"enable_mtu_black_hole_detection,omitempty"`
	MTUBlackHoleThreshold       uint32                `json:"mtu_black_hole_threshold,omitempty"`
}

// ShadowQUIC builds its own TLS configuration and only supports a subset of TLS options.
type ShadowQUICTLSOptions struct {
	Enabled         bool                       `json:"enabled,omitempty"`
	ServerName      string                     `json:"server_name,omitempty"`
	ALPN            badoption.Listable[string] `json:"alpn,omitempty"`
	Certificate     badoption.Listable[string] `json:"certificate,omitempty"`
	CertificatePath string                     `json:"certificate_path,omitempty"`
}

type ShadowQUICOutboundTLSOptions struct {
	ShadowQUICTLSOptions
	JLS *OutboundJLSOptions `json:"jls,omitempty"`
}

type ShadowQUICInboundTLSOptions struct {
	ShadowQUICTLSOptions
	Key     badoption.Listable[string]   `json:"key,omitempty"`
	KeyPath string                       `json:"key_path,omitempty"`
	JLS     *ShadowQUICInboundJLSOptions `json:"jls,omitempty"`
}

type ShadowQUICInboundJLSOptions struct {
	Enabled  bool                       `json:"enabled,omitempty"`
	Users    []auth.User                `json:"users,omitempty"`
	Fallback *ShadowQUICFallbackOptions `json:"fallback,omitempty"`
}

type ShadowQUICFallbackOptions struct {
	InboundJLSFallbackOptions
	RateLimit   uint64             `json:"rate_limit,omitempty"`
	IdleTimeout badoption.Duration `json:"idle_timeout,omitempty"`
}

type ShadowQUICOutboundOptions struct {
	DialerOptions
	ServerOptions
	ShadowQUICOptions
	TLS               *ShadowQUICOutboundTLSOptions `json:"tls,omitempty"`
	UDPOverStream     bool                          `json:"udp_over_stream,omitempty"`
	HopInterval       badoption.Duration            `json:"hop_interval,omitempty"`
	HopIntervalJitter badoption.Duration            `json:"hop_interval_jitter,omitempty"`
}

type ShadowQUICInboundOptions struct {
	ListenOptions
	ShadowQUICOptions
	TLS *ShadowQUICInboundTLSOptions `json:"tls,omitempty"`
}
