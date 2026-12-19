// Package relay is the in-process transport for QALQON's Advanced VPN.
// The Android service owns the TUN, DNS, app selection and flow policy.
package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime/debug"
	"sync"
	"syscall"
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
	"github.com/sagernet/gvisor/pkg/waiter"
)

// Policy is called once per flow, before a socket can send any data.
type Policy interface {
	AllowFlow(protocol int, source []byte, sourcePort int, destination []byte, port int) bool
	ProtectSocket(fd int) bool
}

type Engine struct {
	policy     Policy
	stack      *stack.Stack
	link       *channel.Endpoint
	slots      chan struct{}
	lifetime   context.Context
	stop       context.CancelFunc
	mu         sync.RWMutex
	network    context.Context
	disconnect context.CancelFunc
	dial       func(context.Context, string, string) (net.Conn, error)
}

const (
	goMemoryLimitBytes = 32 * 1024 * 1024
	goGCPercent        = 50
	maxConcurrentFlows = 256
	channelQueueDepth  = 128
	tcpBufferMinBytes  = 4 * 1024
	tcpBufferDefault   = 64 * 1024
	tcpBufferMaxBytes  = 256 * 1024
)

var (
	runtimeTuneOnce  sync.Once
	tcpBufPool       = sync.Pool{New: func() any { b := make([]byte, 16*1024); return &b }}
	udpLocalBufPool  = sync.Pool{New: func() any { b := make([]byte, 4*1024); return &b }}
	udpRemoteBufPool = sync.Pool{New: func() any { b := make([]byte, 16*1024); return &b }}
)

func NewEngine(policy Policy) (*Engine, error) {
	if policy == nil {
		return nil, errors.New("missing VPN policy")
	}
	runtimeTuneOnce.Do(func() {
		debug.SetGCPercent(goGCPercent)
		debug.SetMemoryLimit(goMemoryLimitBytes)
	})
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	rcvOpt := tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     tcpBufferMinBytes,
		Default: tcpBufferDefault,
		Max:     tcpBufferMaxBytes,
	}
	sndOpt := tcpip.TCPSendBufferSizeRangeOption{
		Min:     tcpBufferMinBytes,
		Default: tcpBufferDefault,
		Max:     tcpBufferMaxBytes,
	}
	if s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvOpt) != nil ||
		s.SetTransportProtocolOption(tcp.ProtocolNumber, &sndOpt) != nil {
		s.Destroy()
		return nil, errors.New("could not configure VPN TCP buffers")
	}
	ep := channel.New(channelQueueDepth, 1500, "")
	const nic = 1
	if s.CreateNIC(nic, ep) != nil || s.SetPromiscuousMode(nic, true) != nil || s.SetSpoofing(nic, true) != nil {
		s.Destroy()
		return nil, errors.New("could not initialize VPN interface")
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nic},
		{Destination: header.IPv6EmptySubnet, NIC: nic},
	})
	lifetime, stop := context.WithCancel(context.Background())
	network, disconnect := context.WithCancel(lifetime)
	e := &Engine{policy: policy, stack: s, link: ep, slots: make(chan struct{}, maxConcurrentFlows),
		lifetime: lifetime, stop: stop, network: network, disconnect: disconnect}
	d := &net.Dialer{Timeout: 8 * time.Second, Control: e.protect}
	e.dial = d.DialContext
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, tcpBufferDefault, 96, e.openTCP).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, e.openUDP)
	return e, nil
}

// Inject copies before returning because the JVM reuses the input array.
func (e *Engine) Inject(packet []byte, size int) {
	if size < 20 || size > len(packet) || size > 1500 {
		return
	}
	var protocol tcpip.NetworkProtocolNumber
	switch packet[0] >> 4 {
	case 4:
		protocol = ipv4.ProtocolNumber
	case 6:
		protocol = ipv6.ProtocolNumber
	default:
		return
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.lifetime.Err() != nil {
		return
	}
	// buffer.MakeWithData copies packet[:size] into a gVisor-managed chunk, so no extra pre-copy is needed.
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet[:size])})
	defer pkt.DecRef()
	e.link.InjectInbound(protocol, pkt)
}

// ReadPacket returns one complete IP packet, or nil on shutdown.
func (e *Engine) ReadPacket() []byte {
	p := e.link.ReadContext(e.lifetime)
	if p == nil {
		return nil
	}
	defer p.DecRef()
	out := make([]byte, p.Size())
	n := 0
	for _, chunk := range p.AsSlices() {
		n += copy(out[n:], chunk)
	}
	return out[:n]
}

// Reset closes physical sockets following an Android network handoff.
func (e *Engine) Reset() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lifetime.Err() != nil {
		return
	}
	e.disconnect()
	e.network, e.disconnect = context.WithCancel(e.lifetime)
}

func (e *Engine) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lifetime.Err() == nil {
		e.stop()
		// Release the gomobile global reference: the Android policy owns this engine.
		e.policy = nil
		// Never wait for TCP cleanup on Android's main thread.
		go func() {
			e.stack.Destroy()
			debug.FreeOSMemory()
		}()
	}
}

func (e *Engine) protect(_, _ string, c syscall.RawConn) error {
	e.mu.RLock()
	policy := e.policy
	e.mu.RUnlock()
	ok := false
	if err := c.Control(func(fd uintptr) { ok = policy != nil && policy.ProtectSocket(int(fd)) }); err != nil {
		return err
	}
	if !ok {
		return errors.New("VPN socket protection failed")
	}
	return nil
}

func (e *Engine) reserve() bool {
	select {
	case e.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (e *Engine) connect(id stack.TransportEndpointID, protocol int) (context.Context, net.Conn) {
	e.mu.RLock()
	ctx, policy := e.network, e.policy
	e.mu.RUnlock()
	src, dst := id.RemoteAddress.AsSlice(), id.LocalAddress.AsSlice()
	ip, ok := netip.AddrFromSlice(dst)
	if !ok || ctx.Err() != nil || !ip.Unmap().IsGlobalUnicast() || id.LocalPort == 0 ||
		policy == nil || !policy.AllowFlow(protocol, src, int(id.RemotePort), dst, int(id.LocalPort)) {
		return ctx, nil
	}
	network := "tcp"
	if protocol == 17 {
		network = "udp"
	}
	conn, err := e.dial(ctx, network, netip.AddrPortFrom(ip, id.LocalPort).String())
	if err != nil {
		return ctx, nil
	}
	return ctx, conn
}

func (e *Engine) openTCP(r *tcp.ForwarderRequest) {
	if !e.reserve() {
		r.Complete(true)
		return
	}
	defer func() { <-e.slots }()
	ctx, remote := e.connect(r.ID(), 6)
	if remote == nil {
		r.Complete(true)
		return
	}
	defer remote.Close()
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	r.Complete(err != nil)
	if err != nil {
		return
	}
	local := gonet.NewTCPConn(&wq, ep)
	defer local.Close()
	bridge(ctx, local, remote, false)
}

// Register synchronously so the next datagram goes to the same endpoint.
// The callback borrows the current packet only until CreateEndpoint returns.
func (e *Engine) openUDP(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	if !e.reserve() {
		return false
	}
	var wq waiter.Queue
	ep, err := udp.NewForwarderRequest(e.stack, id, pkt).CreateEndpoint(&wq)
	if err != nil {
		<-e.slots
		return false
	}
	local := gonet.NewUDPConn(&wq, ep)
	go func() {
		defer func() { <-e.slots }()
		defer local.Close()
		ctx, remote := e.connect(id, 17)
		if remote == nil {
			return
		}
		defer remote.Close()
		bridge(ctx, local, remote, true)
	}()
	return true
}

func bridge(ctx context.Context, local, remote net.Conn, datagrams bool) {
	timeout := 5 * time.Minute
	if datagrams {
		timeout = 60 * time.Second
	}
	closeBoth := sync.OnceFunc(func() {
		local.Close()
		remote.Close()
	})
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	renew := func() {
		deadline := time.Now().Add(timeout)
		local.SetDeadline(deadline)
		remote.SetDeadline(deadline)
	}
	renew()
	pump := func(dst, src net.Conn, fromLocal bool) {
		// Re-arming both socket timers on every packet costs CPU during large transfers.
		nextRefresh := time.Now().Add(timeout / 10)
		pool := &tcpBufPool
		if datagrams {
			if fromLocal {
				// gVisor's TUN channel MTU is 1500B; 4 KiB covers standard datagrams with headroom.
				pool = &udpLocalBufPool
			} else {
				pool = &udpRemoteBufPool
			}
		}
		bp := pool.Get().(*[]byte)
		defer pool.Put(bp)
		buf := *bp
		for {
			n, err := src.Read(buf)
			if n > 0 || (datagrams && err == nil) {
				if now := time.Now(); !now.Before(nextRefresh) {
					renew()
					nextRefresh = now.Add(timeout / 10)
				}
				if count, writeErr := dst.Write(buf[:n]); writeErr != nil || count != n {
					closeBoth()
					return
				}
			}
			if err != nil {
				if !datagrams && err == io.EOF {
					if half, ok := dst.(interface{ CloseWrite() error }); ok && half.CloseWrite() == nil {
						return
					}
				}
				closeBoth()
				return
			}
		}
	}
	done := make(chan struct{})
	go func() { defer close(done); pump(remote, local, true) }()
	pump(local, remote, false)
	<-done
}
