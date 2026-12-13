package internet

import (
	"sync"

	"github.com/pires/go-proxyproto"
	"github.com/xtls/xray-core/common/net"
)

// proxyProtocolOptional holds the listening addresses where the PROXY header is optional.
var proxyProtocolOptional sync.Map

// SetProxyProtocolOptional sets whether connections without a PROXY header are accepted on addr
// when AcceptProxyProtocol is enabled. By default they are rejected.
// It only affects listeners created afterwards.
func SetProxyProtocolOptional(addr net.Addr, optional bool) {
	if optional {
		proxyProtocolOptional.Store(addr.String(), struct{}{})
	} else {
		proxyProtocolOptional.Delete(addr.String())
	}
}

func proxyProtocolPolicy(addr net.Addr) proxyproto.Policy {
	if _, ok := proxyProtocolOptional.Load(addr.String()); ok {
		return proxyproto.USE
	}
	return proxyproto.REQUIRE
}
