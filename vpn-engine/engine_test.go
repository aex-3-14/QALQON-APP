package relay

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
)

type testPolicy struct{ allow bool }

func (p testPolicy) ProtectSocket(fd int) bool { return p.allow && fd == 42 }
func (p testPolicy) AllowFlow(proto int, src []byte, srcPort int, dst []byte, port int) bool {
	return p.allow && (proto == 6 || proto == 17) && srcPort != 0 && len(src) == len(dst) && port == 443
}

// Connect two user-space stacks with IP packets in both directions. Only the
// destination socket is replaced, so the test never contacts an external host.
func testNetwork(t *testing.T, proto tcpip.NetworkProtocolNumber, allow bool) (*Engine, *stack.Stack, tcpip.FullAddress) {
	t.Helper()
	client := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	link := channel.New(256, 1500, "")
	if err := client.CreateNIC(1, link); err != nil {
		t.Fatal(err)
	}
	source, dest, subnet := "10.88.0.2", "192.0.2.7", header.IPv4EmptySubnet
	if proto == ipv6.ProtocolNumber {
		source, dest, subnet = "fd88::2", "2001:db8::7", header.IPv6EmptySubnet
	}
	parse := func(s string) tcpip.Address {
		ip := net.ParseIP(s)
		if ip.To4() != nil {
			ip = ip.To4()
		}
		return tcpip.AddrFromSlice(ip)
	}
	if err := client.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: parse(source).WithPrefix()}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	client.SetRouteTable([]tcpip.Route{{Destination: subnet, NIC: 1}})
	e, err := NewEngine(testPolicy{allow})
	if err != nil {
		t.Fatal(err)
	}
	e.dial = func(_ context.Context, network, address string) (net.Conn, error) {
		if !allow || address != net.JoinHostPort(dest, "443") {
			t.Errorf("unexpected connection %s %s", network, address)
		}
		socket, echo := net.Pipe()
		go func() { defer echo.Close(); io.Copy(echo, echo) }()
		return socket, nil
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			p := link.ReadContext(e.lifetime)
			if p == nil {
				return
			}
			v := p.ToView()
			e.Inject(v.AsSlice(), v.Size())
			v.Release()
			p.DecRef()
		}
	}()
	go func() {
		defer wg.Done()
		for {
			reply := e.ReadPacket()
			if reply == nil {
				return
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(reply)})
			link.InjectInbound(proto, pkt)
			pkt.DecRef()
		}
	}()
	t.Cleanup(func() { e.Close(); wg.Wait(); client.Destroy() })
	return e, client, tcpip.FullAddress{NIC: 1, Addr: parse(dest), Port: 443}
}

func TestRoundTrip(t *testing.T) {
	for _, proto := range []tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber, ipv6.ProtocolNumber} {
		for _, network := range []string{"tcp", "udp"} {
			name := network + "4"
			if proto == ipv6.ProtocolNumber {
				name = network + "6"
			}
			t.Run(name, func(t *testing.T) {
				e, c, dst := testNetwork(t, proto, true)
				for attempt := 0; attempt < 2; attempt++ {
					ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
					var conn net.Conn
					var err error
					if network == "udp" {
						conn, err = gonet.DialUDP(c, nil, &dst, proto)
					} else {
						conn, err = gonet.DialContextTCP(ctx, c, dst, proto)
					}
					cancel()
					if err != nil {
						t.Fatal(err)
					}
					conn.SetDeadline(time.Now().Add(3 * time.Second))
					size := 1200
					if network == "tcp" {
						size = 64000
					}
					for i := 1; i <= 3; i++ {
						data := bytes.Repeat([]byte{byte(i)}, size)
						if _, err = conn.Write(data); err != nil {
							t.Fatal(err)
						}
						out := make([]byte, len(data))
						if _, err = io.ReadFull(conn, out); err != nil {
							t.Fatal(err)
						}
						if !bytes.Equal(out, data) {
							t.Fatal("altered data")
						}
					}
					e.Reset()
					conn.Close()
				}
			})
		}
	}
}

func TestBlockedConnection(t *testing.T) {
	_, c, dst := testNetwork(t, ipv4.ProtocolNumber, false)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if _, err := gonet.DialContextTCP(ctx, c, dst, ipv4.ProtocolNumber); err == nil || ctx.Err() != nil {
		t.Fatalf("expected immediate refusal, got %v", err)
	}
}

type fakeFD struct{ syscall.RawConn }

func (fakeFD) Control(fn func(uintptr)) error { fn(42); return nil }
func TestProtectionRequired(t *testing.T) {
	for _, allow := range []bool{false, true} {
		e := Engine{policy: testPolicy{allow}}
		if (e.protect("udp", "", fakeFD{}) == nil) != allow {
			t.Fatal("unprotected socket")
		}
	}
}
