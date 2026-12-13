package internet_test

import (
	"context"
	"io"
	"net"
	"testing"

	"github.com/pires/go-proxyproto"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/transport/internet"
)

func TestProxyProtocolOptional(t *testing.T) {
	const payload = "\x16\x03\x01hello"

	// returns the remote IP and data seen by the listener
	dial := func(t *testing.T, optional, header bool) (string, string, error) {
		free, err := net.Listen("tcp", "127.0.0.1:0")
		common.Must(err)
		addr := free.Addr()
		common.Must(free.Close())

		internet.SetProxyProtocolOptional(addr, optional)
		defer internet.SetProxyProtocolOptional(addr, false)
		l, err := internet.ListenSystem(context.Background(), addr, &internet.SocketConfig{AcceptProxyProtocol: true})
		common.Must(err)
		defer l.Close()

		client, err := net.Dial("tcp", addr.String())
		common.Must(err)
		if header {
			h := proxyproto.HeaderProxyFromAddrs(2, &net.TCPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 5555}, addr)
			common.Must2(h.WriteTo(client))
		}
		common.Must2(client.Write([]byte(payload)))
		common.Must(client.Close())

		conn, err := l.Accept()
		common.Must(err)
		defer conn.Close()
		data, err := io.ReadAll(conn)
		return conn.RemoteAddr().(*net.TCPAddr).IP.String(), string(data), err
	}

	for _, c := range []struct {
		name             string
		optional, header bool
		ip               string
		rejected         bool
	}{
		{"required with header", false, true, "203.0.113.9", false},
		{"required without header", false, false, "", true},
		{"optional with header", true, true, "203.0.113.9", false},
		{"optional without header", true, false, "127.0.0.1", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ip, data, err := dial(t, c.optional, c.header)
			if c.rejected {
				if err == nil {
					t.Fatal("expected the connection to be rejected")
				}
				return
			}
			if err != nil || ip != c.ip || data != payload {
				t.Fatalf("ip = %s, data = %q, err = %v", ip, data, err)
			}
		})
	}
}
