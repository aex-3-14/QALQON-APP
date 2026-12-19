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

func TestCloseDestinationClosesOnlyTargetFlows(t *testing.T) {
	for _, tc := range []struct {
		name    string
		proto   tcpip.NetworkProtocolNumber
		network string
	}{
		{"tcp4", ipv4.ProtocolNumber, "tcp"},
		{"udp4", ipv4.ProtocolNumber, "udp"},
		{"tcp6", ipv6.ProtocolNumber, "tcp"},
		{"udp6", ipv6.ProtocolNumber, "udp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, c, targetDst := testNetwork(t, tc.proto, true)
			otherDst := targetDst
			if tc.proto == ipv4.ProtocolNumber {
				otherDst.Addr = tcpip.AddrFromSlice(net.ParseIP("192.0.2.8").To4())
			} else {
				otherDst.Addr = tcpip.AddrFromSlice(net.ParseIP("2001:db8::8").To16())
			}
			e.dial = func(_ context.Context, _ string, _ string) (net.Conn, error) {
				socket, echo := net.Pipe()
				go func() { defer echo.Close(); io.Copy(echo, echo) }()
				return socket, nil
			}
			dial := func(dst tcpip.FullAddress) net.Conn {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				var conn net.Conn
				var err error
				if tc.network == "udp" {
					conn, err = gonet.DialUDP(c, nil, &dst, tc.proto)
				} else {
					conn, err = gonet.DialContextTCP(ctx, c, dst, tc.proto)
				}
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { conn.Close() })
				conn.SetDeadline(time.Now().Add(3 * time.Second))
				return conn
			}
			targetConn := dial(targetDst)
			otherConn := dial(otherDst)

			roundTrip := func(conn net.Conn, b byte) error {
				payload := bytes.Repeat([]byte{b}, 64)
				if _, err := conn.Write(payload); err != nil {
					return err
				}
				out := make([]byte, len(payload))
				_, err := io.ReadFull(conn, out)
				return err
			}
			if err := roundTrip(targetConn, 1); err != nil {
				t.Fatalf("target initial round trip failed: %v", err)
			}
			if err := roundTrip(otherConn, 2); err != nil {
				t.Fatalf("other initial round trip failed: %v", err)
			}

			// Start a blocked read on targetConn so we confirm CloseDestination wakes it promptly.
			readErr := make(chan error, 1)
			targetConn.SetReadDeadline(time.Now().Add(5 * time.Second))
			go func() {
				buf := make([]byte, 64)
				_, err := targetConn.Read(buf)
				readErr <- err
			}()

			// Wait briefly for the target flow goroutine to be active and call CloseDestination.
			e.CloseDestination(targetDst.Addr.AsSlice())

			// Unrelated flow must remain alive.
			if err := roundTrip(otherConn, 3); err != nil {
				t.Fatalf("unrelated destination was disrupted: %v", err)
			}

			if tc.network == "tcp" {
				select {
				case err := <-readErr:
					if err == nil {
						t.Fatal("expected error reading from closed target TCP flow")
					}
				case <-time.After(2 * time.Second):
					t.Fatal("target TCP flow was not actively torn down by CloseDestination")
				}
			} else {
				// UDP flow remote socket is closed so further datagrams receive no echo.
				targetConn.SetDeadline(time.Now().Add(250 * time.Millisecond))
				_ = roundTrip(targetConn, 4)
				select {
				case err := <-readErr:
					if err == nil {
						t.Fatal("expected target UDP flow to stop echoing after CloseDestination")
					}
				case <-time.After(1 * time.Second):
					t.Fatal("target UDP read did not terminate after CloseDestination")
				}
			}
		})
	}
}

func TestCloseDestinationCancelsInFlightDial(t *testing.T) {
	e, c, dst := testNetwork(t, ipv4.ProtocolNumber, true)
	dialStarted := make(chan struct{}, 1)
	dialCanceled := make(chan struct{}, 1)
	e.dial = func(ctx context.Context, _ string, _ string) (net.Conn, error) {
		select {
		case dialStarted <- struct{}{}:
		default:
		}
		<-ctx.Done()
		select {
		case dialCanceled <- struct{}{}:
		default:
		}
		return nil, ctx.Err()
	}

	go func() {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		_, _ = gonet.DialContextTCP(ctx, c, dst, ipv4.ProtocolNumber)
	}()

	select {
	case <-dialStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("dial never started")
	}

	e.CloseDestination(net.ParseIP("192.0.2.7").To16()) // IPv4-mapped IPv6

	select {
	case <-dialCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight dial was not cancelled by CloseDestination")
	}
}
