//go:build !with_utls

package shadowquic

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.ShadowQUICInboundOptions](registry, C.TypeShadowQUIC, NewInbound)
}

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.ShadowQUICOutboundOptions](registry, C.TypeShadowQUIC, NewOutbound)
}

var errMissingUTLS = E.New("ShadowQUIC requires uTLS, rebuild with -tags with_quic,with_utls")

func NewInbound(context.Context, adapter.Router, log.ContextLogger, string, option.ShadowQUICInboundOptions) (adapter.Inbound, error) {
	return nil, errMissingUTLS
}

func NewOutbound(context.Context, adapter.Router, log.ContextLogger, string, option.ShadowQUICOutboundOptions) (adapter.Outbound, error) {
	return nil, errMissingUTLS
}
