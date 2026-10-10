package outbound

// Tests for the fork-only ip-stack.silent (ipstack_silent.go). Two mihomo IP
// stacks are linked back to back: the client is the outbound's own stack, built
// by forkNewIPStack exactly as wireguard and openvpn do, and the peer plays the
// far end of the tunnel. Every packet the client puts on the link is recorded
// after the filter. TestSilentIPStackProductionHooks checks that the two
// outbounds really build their stack that way.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/structure"

	"github.com/metacubex/mipstack"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	silentClient4 = netip.MustParsePrefix("10.7.0.2/32")
	silentClient6 = netip.MustParsePrefix("fd07::2/128")
	silentPeer4   = netip.MustParsePrefix("10.7.0.1/32")
	silentPeer6   = netip.MustParsePrefix("fd07::1/128")
)

type silentTestLink struct {
	client ipStack
	peer   *mipstack.Stack

	mu   sync.Mutex
	sent [][]byte // what the client put on the link
}

func newSilentTestLink(t *testing.T, silent bool) *silentTestLink {
	t.Helper()
	option := IPStackOption{Silent: silent}
	option.normalize()
	require.NoError(t, option.validate())
	client, err := forkNewIPStack(option, []netip.Prefix{silentClient4, silentClient6}, 1420)
	require.NoError(t, err)
	_, wrapped := client.(*silentIPStack)
	require.Equal(t, silent, wrapped, "forkNewIPStack must wrap the mihomo IP stack exactly when silent is set")

	peer, err := mipstack.New(mipstack.Config{
		LocalAddresses: []netip.Prefix{silentPeer4, silentPeer6},
		MTU:            1420,
	})
	require.NoError(t, err)
	require.NoError(t, client.Start())
	require.NoError(t, peer.Start())

	l := &silentTestLink{client: client, peer: peer}
	t.Cleanup(func() {
		_ = client.Close()
		_ = peer.Close()
	})
	go l.pump(client, peer, true)
	go l.pump(peer, client, false)
	return l
}

func (l *silentTestLink) pump(from, to ipStack, record bool) {
	buffers := make([][]byte, 8)
	for i := range buffers {
		buffers[i] = make([]byte, 65535)
	}
	sizes := make([]int, len(buffers))
	for {
		n, err := from.Read(buffers, sizes, 0)
		for i := 0; i < n; i++ {
			packet := append([]byte(nil), buffers[i][:sizes[i]]...)
			if record {
				l.mu.Lock()
				l.sent = append(l.sent, packet)
				l.mu.Unlock()
			}
			_, _ = to.Write([][]byte{packet}, 0)
		}
		if err != nil {
			return
		}
	}
}

// answers describes the client's packets that answer someone else: ICMP and
// ICMPv6 other than Echo Request, IGMP, and TCP resets. It decodes them with the
// stack's own codec, independently of the filter's parser.
func (l *silentTestLink) answers(t *testing.T) []string {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var answers []string
	for _, packet := range l.sent {
		p, err := mipstack.ParseIPPacket(packet)
		require.NoError(t, err)
		protocol, _, err := p.UpperLayer()
		require.NoError(t, err)
		switch protocol {
		case mipstack.ProtocolICMPv4, mipstack.ProtocolICMPv6:
			message, err := p.ICMPMessage()
			require.NoError(t, err)
			if message.Type != mipstack.ICMPv4TypeEchoRequest && message.Type != mipstack.ICMPv6TypeEchoRequest {
				answers = append(answers, fmt.Sprintf("icmp type %d to %s", message.Type, p.Destination))
			}
		case mipstack.ProtocolIGMP:
			answers = append(answers, "igmp to "+p.Destination.String())
		case mipstack.ProtocolTCP:
			segment, err := p.TCPSegment()
			require.NoError(t, err)
			if segment.Flags&mipstack.TCPFlagRST != 0 {
				answers = append(answers, "tcp reset to "+segment.Destination.String())
			}
		}
	}
	return answers
}

func echoRequestPayload(t *testing.T, source, destination netip.Addr) []byte {
	t.Helper()
	message := mipstack.ICMPMessage{Source: source, Destination: destination}
	require.NoError(t, message.SetEchoRequest(0x1234, 1, []byte("silent")))
	payload, err := message.MarshalBinary()
	require.NoError(t, err)
	return payload
}

func icmpNetwork(address netip.Addr) string {
	if address.Is4() {
		return "ip4:icmp"
	}
	return "ip6:ipv6-icmp"
}

// probe scans the client from the peer the way a scanner would: a TCP connect
// to a closed port, an ACK segment for no connection, a ping, and a datagram to
// a closed UDP port. It reports whether the connect was refused and whether the
// ping was answered.
func (l *silentTestLink) probe(t *testing.T, peer, client netip.Addr) (refused, pinged bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := l.peer.DialTCP(ctx, "tcp", netip.AddrPort{}, netip.AddrPortFrom(client, 80))
	require.Error(t, err)
	if conn != nil {
		_ = conn.Close()
	}
	refused = errors.Is(err, syscall.ECONNREFUSED)

	rawTCPNetwork := "ip6:tcp"
	if peer.Is4() {
		rawTCPNetwork = "ip4:tcp"
	}
	rawTCP, err := l.peer.DialIP(context.Background(), rawTCPNetwork, peer, client)
	require.NoError(t, err)
	segment, err := mipstack.TCPSegment{
		Source:               netip.AddrPortFrom(peer, 40000),
		Destination:          netip.AddrPortFrom(client, 8080),
		SequenceNumber:       1000,
		AcknowledgmentNumber: 2000,
		Flags:                mipstack.TCPFlagACK,
		WindowSize:           1024,
	}.MarshalBinary()
	require.NoError(t, err)
	_, err = rawTCP.Write(segment)
	require.NoError(t, err)
	_ = rawTCP.Close()

	ping, err := l.peer.DialIP(context.Background(), icmpNetwork(peer), peer, client)
	require.NoError(t, err)
	defer ping.Close()
	_, err = ping.Write(echoRequestPayload(t, peer, client))
	require.NoError(t, err)
	require.NoError(t, ping.SetReadDeadline(time.Now().Add(500*time.Millisecond)))
	reply := make([]byte, 1500)
	_, err = ping.Read(reply)
	pinged = err == nil

	udp, err := l.peer.DialUDP(context.Background(), "udp", netip.AddrPort{}, netip.AddrPortFrom(client, 53))
	require.NoError(t, err)
	_, err = udp.Write([]byte("scan"))
	require.NoError(t, err)
	_ = udp.Close()
	return refused, pinged
}

func TestSilentIPStackAnswersScansWhenOff(t *testing.T) {
	l := newSilentTestLink(t, false)
	for _, pair := range [][2]netip.Addr{{silentPeer4.Addr(), silentClient4.Addr()}, {silentPeer6.Addr(), silentClient6.Addr()}} {
		refused, pinged := l.probe(t, pair[0], pair[1])
		assert.True(t, refused, "connect to %s must be refused", pair[1])
		assert.True(t, pinged, "ping to %s must be answered", pair[1])
	}
	// The stack's own behavior the silent mode suppresses, so that the
	// silent test below cannot pass by not probing at all.
	assert.Eventually(t, func() bool {
		answers := l.answers(t)
		want := []string{
			"tcp reset to 10.7.0.1:", "tcp reset to [fd07::1]:", // SYN and ACK probes
			"icmp type 0 to 10.7.0.1", "icmp type 129 to fd07::1", // Echo Reply
			"icmp type 3 to 10.7.0.1", "icmp type 1 to fd07::1", // Port Unreachable
		}
		for _, prefix := range want {
			found := false
			for _, answer := range answers {
				if len(answer) >= len(prefix) && answer[:len(prefix)] == prefix {
					found = true
				}
			}
			if !found {
				return false
			}
		}
		return true
	}, 3*time.Second, 50*time.Millisecond, "answers without silent: %v", l.answers(t))
}

func TestSilentIPStackIgnoresScans(t *testing.T) {
	l := newSilentTestLink(t, true)
	for _, pair := range [][2]netip.Addr{{silentPeer4.Addr(), silentClient4.Addr()}, {silentPeer6.Addr(), silentClient6.Addr()}} {
		refused, pinged := l.probe(t, pair[0], pair[1])
		assert.False(t, refused, "connect to %s must time out, not be refused", pair[1])
		assert.False(t, pinged, "ping to %s must go unanswered", pair[1])
	}
	time.Sleep(300 * time.Millisecond) // let late answers reach the record
	assert.Empty(t, l.answers(t))
}

func TestSilentIPStackKeepsOwnTraffic(t *testing.T) {
	// The same traffic must behave the same with the switch off and on.
	for _, silent := range []bool{false, true} {
		l := newSilentTestLink(t, silent)
		for _, pair := range [][2]netip.Addr{{silentPeer4.Addr(), silentClient4.Addr()}, {silentPeer6.Addr(), silentClient6.Addr()}} {
			peer, client := pair[0], pair[1]
			t.Run(fmt.Sprintf("silent=%t/%s", silent, peer), func(t *testing.T) {
				l.testOwnTraffic(t, peer, client)
			})
		}
	}
}

func (l *silentTestLink) testOwnTraffic(t *testing.T, peer, client netip.Addr) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// TCP: a connection this side opens works, and its reset
	// still reaches the peer.
	listener, err := l.peer.ListenTCP(ctx, "tcp", netip.AddrPortFrom(peer, 80))
	require.NoError(t, err)
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
		close(accepted)
	}()
	conn, err := l.client.DialTCP(ctx, "tcp", netip.AddrPort{}, netip.AddrPortFrom(peer, 80))
	require.NoError(t, err)
	_, err = conn.Write([]byte("hello"))
	require.NoError(t, err)
	server := <-accepted
	require.NotNil(t, server)
	defer server.Close()
	buf := make([]byte, 16)
	n, err := io.ReadAtLeast(server, buf, 5)
	require.NoError(t, err)
	assert.Equal(t, "hello", string(buf[:n]))
	_, err = server.Write([]byte("world"))
	require.NoError(t, err)
	n, err = io.ReadAtLeast(conn, buf, 5)
	require.NoError(t, err)
	assert.Equal(t, "world", string(buf[:n]))

	// An abortive close: the client puts a reset on the link and the peer's
	// connection is torn down, so that writing to it fails. After a plain
	// FIN the peer could still write.
	local := conn.LocalAddr().String()
	require.NoError(t, conn.(*mipstack.TCPConn).SetLinger(0))
	require.NoError(t, conn.Close())
	require.NoError(t, server.SetReadDeadline(time.Now().Add(3*time.Second)))
	_, err = server.Read(buf)
	require.Error(t, err)
	assert.Contains(t, l.answers(t), "tcp reset to "+netip.AddrPortFrom(peer, 80).String(),
		"the reset of a connection this side opened (%s) must go through", local)
	assert.Eventually(t, func() bool {
		_, err := server.Write([]byte("late"))
		return err != nil
	}, 3*time.Second, 50*time.Millisecond, "the peer's connection must be reset")

	// UDP: a session gets its replies, from any source as before.
	pc, err := l.client.ListenUDP(ctx, "udp", netip.AddrPort{})
	require.NoError(t, err)
	defer pc.Close()
	echo, err := l.peer.ListenUDP(ctx, "udp", netip.AddrPortFrom(peer, 5353))
	require.NoError(t, err)
	defer echo.Close()
	other, err := l.peer.ListenUDP(ctx, "udp", netip.AddrPortFrom(peer, 5454))
	require.NoError(t, err)
	defer other.Close()
	_, err = pc.WriteTo([]byte("ping"), net.UDPAddrFromAddrPort(netip.AddrPortFrom(peer, 5353)))
	require.NoError(t, err)
	require.NoError(t, echo.SetReadDeadline(time.Now().Add(3*time.Second)))
	n, from, err := echo.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(buf[:n]))
	_, err = echo.WriteTo([]byte("pong"), from)
	require.NoError(t, err)
	_, err = other.WriteTo([]byte("cone"), from)
	require.NoError(t, err)
	require.NoError(t, pc.SetReadDeadline(time.Now().Add(3*time.Second)))
	got := map[string]bool{}
	for len(got) < 2 {
		n, _, err = pc.ReadFrom(buf)
		require.NoError(t, err)
		got[string(buf[:n])] = true
	}
	assert.Equal(t, map[string]bool{"pong": true, "cone": true}, got)

	// Ping through the tunnel: the Echo Request goes out and the
	// Echo Reply comes back. The outbound stacks read and write
	// IP sockets with the IP header included.
	ping, err := l.client.DialIP(ctx, icmpNetwork(client), client, peer)
	require.NoError(t, err)
	defer ping.Close()
	protocol := mipstack.ProtocolICMPv4
	if client.Is6() {
		protocol = mipstack.ProtocolICMPv6
	}
	request, err := mipstack.IPPacket{
		Source:      client,
		Destination: peer,
		Protocol:    protocol,
		HopLimit:    64,
		Payload:     echoRequestPayload(t, client, peer),
	}.MarshalBinary()
	require.NoError(t, err)
	_, err = ping.Write(request)
	require.NoError(t, err)
	require.NoError(t, ping.SetReadDeadline(time.Now().Add(3*time.Second)))
	replyBuf := make([]byte, 1500)
	n, err = ping.Read(replyBuf)
	require.NoError(t, err)
	replyPacket, err := mipstack.ParseIPPacket(replyBuf[:n])
	require.NoError(t, err)
	reply, err := replyPacket.ICMPMessage()
	require.NoError(t, err)
	assert.True(t, reply.IsEchoReply(), "got ICMP type %d", reply.Type)
}

// silentSegment is an outgoing TCP segment from the client's localPort.
func silentSegment(localPort uint16, flags byte) silentPacket {
	transport := make([]byte, 20)
	binary.BigEndian.PutUint16(transport[0:2], localPort)
	binary.BigEndian.PutUint16(transport[2:4], 443)
	transport[13] = flags
	return silentPacket{
		source:        silentClient4.Addr(),
		destination:   silentPeer4.Addr(),
		protocol:      ipProtocolTCP,
		firstFragment: true,
		transport:     transport,
	}
}

const silentSYN, silentACK = 0x02, 0x10

func TestSilentIPStackForgetsIdleConnections(t *testing.T) {
	s := newSilentIPStack(nil)
	segment := func(flags byte) silentPacket { return silentSegment(50000, flags) }
	assert.False(t, s.allowTCPLocked(segment(tcpFlagRST), 0), "a reset on an unknown connection is withheld")
	assert.True(t, s.allowTCPLocked(segment(silentSYN), 0))
	assert.True(t, s.allowTCPLocked(segment(tcpFlagRST|silentACK), time.Minute))
	assert.True(t, s.allowTCPLocked(segment(silentACK), 2*time.Minute)) // keepalive refreshes
	expiry := 2*time.Minute + silentTCPIdleTimeout
	assert.True(t, s.allowTCPLocked(segment(tcpFlagRST), expiry))
	// Past the idle timeout the reset is withheld at once, not only after
	// the next sweep.
	assert.False(t, s.allowTCPLocked(segment(tcpFlagRST), expiry+time.Second))
	s.sweepLocked(expiry + time.Second)
	assert.Empty(t, s.conns)
}

func TestSilentIPStackFullTable(t *testing.T) {
	s := newSilentIPStack(nil)
	s.maxConns = 4
	for port := uint16(1); port <= 4; port++ {
		require.True(t, s.allowTCPLocked(silentSegment(port, silentSYN), 0))
	}
	s.lastSweep = 0

	// A new connection on a full table of live ones sweeps once, finds
	// nothing to drop, and goes untracked: its reset is withheld.
	now := time.Minute
	assert.True(t, s.allowTCPLocked(silentSegment(100, silentSYN), now))
	assert.Equal(t, now, s.lastSweep)
	assert.False(t, s.allowTCPLocked(silentSegment(100, tcpFlagRST), now))

	// Its next segments do not sweep the table again within the second,
	// while the tracked connections keep their resets.
	for i := 1; i <= 100; i++ {
		s.allowTCPLocked(silentSegment(100, silentACK), now+time.Duration(i)*time.Millisecond)
	}
	assert.Equal(t, now, s.lastSweep)
	assert.True(t, s.allowTCPLocked(silentSegment(1, tcpFlagRST), now+time.Second/2))

	// Once tracked connections go idle, the next sweep makes room.
	s.allowTCPLocked(silentSegment(1, silentACK), now)
	later := silentTCPIdleTimeout + 2*time.Second
	assert.True(t, s.allowTCPLocked(silentSegment(100, silentACK), later))
	assert.Equal(t, later, s.lastSweep)
	assert.Len(t, s.conns, 2) // port 1, refreshed at now, and port 100
	assert.True(t, s.allowTCPLocked(silentSegment(100, tcpFlagRST), later))
}

func TestSilentIPStackParsesFragments(t *testing.T) {
	client, peer := silentClient6.Addr(), silentPeer6.Addr()
	echo := echoRequestPayload(t, peer, client)

	// Hop-by-Hop (PadN) and a first Fragment header before the ICMPv6 header.
	first := append([]byte{44, 0, 1, 4, 0, 0, 0, 0}, // Hop-by-Hop: next Fragment, PadN
		58, 0, 0, 1, 0, 0, 0, 7) // Fragment: next ICMPv6, offset 0, M set
	first = append(first, echo...)
	packet, err := mipstack.IPPacket{Source: peer, Destination: client, Protocol: 0, HopLimit: 64, Payload: first}.MarshalRawBinary()
	require.NoError(t, err)
	p, ok := parseSilentPacket(packet)
	require.True(t, ok)
	assert.True(t, p.firstFragment)
	assert.EqualValues(t, ipProtocolICMPv6, p.protocol)
	assert.True(t, isSilentEchoRequest(packet))

	// A later fragment carries no header to look at.
	later := append([]byte{58, 0, 0, 16, 0, 0, 0, 7}, echo...) // offset 2 (16 bytes)
	packet, err = mipstack.IPPacket{Source: peer, Destination: client, Protocol: 44, HopLimit: 64, Payload: later}.MarshalRawBinary()
	require.NoError(t, err)
	p, ok = parseSilentPacket(packet)
	require.True(t, ok)
	assert.False(t, p.firstFragment)
	assert.False(t, isSilentEchoRequest(packet))

	// An IPv4 first fragment of an Echo Request, and a later one.
	v4 := echoRequestPayload(t, silentPeer4.Addr(), silentClient4.Addr())
	packet, err = mipstack.IPPacket{Source: silentPeer4.Addr(), Destination: silentClient4.Addr(), Protocol: 1, HopLimit: 64, MoreFragments: true, Payload: v4}.MarshalRawBinary()
	require.NoError(t, err)
	assert.True(t, isSilentEchoRequest(packet))
	packet, err = mipstack.IPPacket{Source: silentPeer4.Addr(), Destination: silentClient4.Addr(), Protocol: 1, HopLimit: 64, FragmentOffset: 8, Payload: v4}.MarshalRawBinary()
	require.NoError(t, err)
	assert.False(t, isSilentEchoRequest(packet))
}

// silentRecordingStack is an ipStack whose Write records what reaches it and
// fails after a set number of packets.
type silentRecordingStack struct {
	ipStack
	written [][]byte
	failAt  int
}

func (s *silentRecordingStack) Write(buffers [][]byte, offset int) (int, error) {
	for i, buffer := range buffers {
		if i == s.failAt {
			return i, syscall.ENOBUFS
		}
		s.written = append(s.written, buffer[offset:])
	}
	return len(buffers), nil
}

func TestSilentIPStackWriteDropsEchoRequests(t *testing.T) {
	echo, err := mipstack.IPPacket{Source: silentPeer4.Addr(), Destination: silentClient4.Addr(), Protocol: 1, HopLimit: 64,
		Payload: echoRequestPayload(t, silentPeer4.Addr(), silentClient4.Addr())}.MarshalBinary()
	require.NoError(t, err)
	udp, err := mipstack.IPPacket{Source: silentPeer4.Addr(), Destination: silentClient4.Addr(), Protocol: 17, HopLimit: 64,
		Payload: []byte{0, 53, 0, 53, 0, 8, 0, 0}}.MarshalBinary()
	require.NoError(t, err)

	inner := &silentRecordingStack{failAt: -1}
	s := newSilentIPStack(inner)
	n, err := s.Write([][]byte{udp, echo, udp, echo}, 0)
	require.NoError(t, err)
	assert.Equal(t, 4, n)
	assert.Equal(t, [][]byte{udp, udp}, inner.written)

	n, err = s.Write([][]byte{echo, echo}, 0)
	require.NoError(t, err)
	assert.Equal(t, 2, n)

	// The stack fails on its second packet, the third one handed in: the
	// two before it count as done, the dropped Echo Request included.
	inner = &silentRecordingStack{failAt: 1}
	s = newSilentIPStack(inner)
	n, err = s.Write([][]byte{udp, echo, udp, udp}, 0)
	assert.ErrorIs(t, err, syscall.ENOBUFS)
	assert.Equal(t, 2, n)
}

// silentRequiredFields are the fields wireguard and openvpn cannot do without.
func silentRequiredFields() map[string]any {
	return map[string]any{"name": "test", "server": "example.com", "port": 1, "private-key": "key", "ca": "ca"}
}

// TestSilentIPStackOption decodes the option the way adapter.ParseProxy does.
func TestSilentIPStackOption(t *testing.T) {
	decoder := structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
	for _, silent := range []bool{false, true} {
		mapping := silentRequiredFields()
		mapping["ip-stack"] = map[string]any{"mode": "mips", "silent": silent}
		var wg WireGuardOption
		require.NoError(t, decoder.Decode(mapping, &wg))
		assert.Equal(t, silent, wg.IPStack.Silent)
		var ovpn OpenVPNOption
		require.NoError(t, decoder.Decode(mapping, &ovpn))
		assert.Equal(t, silent, ovpn.IPStack.Silent)
	}
	var wg WireGuardOption
	require.NoError(t, decoder.Decode(silentRequiredFields(), &wg))
	assert.False(t, wg.IPStack.Silent, "silent is off by default")

	stack, err := newIPStack(IPStackOption{Mode: "gvisor", Silent: true}, []netip.Prefix{silentClient4}, 1420)
	if err == nil { // gVisor compiled in: it is left alone
		defer stack.Close()
		assert.Equal(t, stack, forkSilentIPStack(IPStackOption{Mode: "gvisor", Silent: true}, stack))
	}
}

// TestSilentIPStackProductionHooks checks the two outbounds' own construction
// path, which the other tests bypass: a rebase that applies cleanly could still
// leave a stack created without the filter.
func TestSilentIPStackProductionHooks(t *testing.T) {
	// No stack of theirs is created other than by forkNewIPStack.
	for _, file := range []string{"wireguard.go", "openvpn.go"} {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		require.NoError(t, err)
		calls := map[string]int{}
		ast.Inspect(parsed, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok {
				if ident, ok := call.Fun.(*ast.Ident); ok {
					calls[ident.Name]++
				}
			}
			return true
		})
		assert.Zero(t, calls["newIPStack"], "%s must create its stack with forkNewIPStack, not newIPStack", file)
		assert.Positive(t, calls["forkNewIPStack"], "%s no longer calls forkNewIPStack", file)
	}

	// WireGuard builds its device without a handshake, so its real init can
	// run here: the stack it ends up with is filtered exactly when silent is
	// set. (OpenVPN needs a server for that and is covered by the check above.)
	for _, silent := range []bool{false, true} {
		t.Run(fmt.Sprintf("wireguard/silent=%t", silent), func(t *testing.T) {
			w, err := NewWireGuard(WireGuardOption{
				Name: "silent-hook-test",
				WireGuardPeerOption: WireGuardPeerOption{
					Server:    "127.0.0.1",
					Port:      9, // discard: nothing answers the handshake
					PublicKey: "Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo=",
				},
				Ip:         silentClient4.Addr().String(),
				PrivateKey: "eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU=",
				MTU:        1408,
				IPStack:    IPStackOption{Silent: silent},
			})
			require.NoError(t, err)
			defer w.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			require.NoError(t, w.init(ctx))
			device, ok := w.tunDevice.(*ipStackWireguardDevice)
			require.True(t, ok, "unexpected device %T", w.tunDevice)
			_, wrapped := device.ipStack.(*silentIPStack)
			assert.Equal(t, silent, wrapped)
		})
	}
}
