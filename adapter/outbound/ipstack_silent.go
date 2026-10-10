package outbound

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/mipstack"
)

// Fork-only feature: ip-stack.silent.
//
// With silent: true, the mihomo IP stack (mode auto or mips) of a wireguard or
// openvpn outbound stops answering traffic it did not ask for, such as a port
// scan or a ping from the far end of the tunnel: it sends no ICMP or ICMPv6
// message (Echo Reply, Port or Protocol Unreachable, Parameter Problem,
// reassembly Time Exceeded, MLD), no IGMP, and no TCP reset for a connection
// it did not open. A scan then sees nothing at all instead of a live host whose
// ports are all closed. Everything this side starts keeps working: its TCP
// connections, resets included, its UDP sessions, and ping through the tunnel
// (Echo Requests go out, Echo Replies come in).
//
// It is a filter around the packet surface of the stack, which itself runs
// unmodified:
//   - Write, the packets coming from the tunnel, drops ICMP and ICMPv6 Echo
//     Requests, so that no reply is ever built. This also covers a fragmented
//     request: its first fragment is dropped, so it is never reassembled.
//   - Read, the packets going into the tunnel, drops every ICMP and ICMPv6
//     message but Echo Request, every IGMP message, and every TCP reset on a
//     connection this side did not open.
//
// These outbounds only dial: neither listens on its stack, so every TCP segment
// the stack sends other than a reset belongs to a connection this side opened.
// The filter remembers the 4-tuple of each such segment for
// silentTCPIdleTimeout; the stack's TCP keepalive (15 s, set in newIPStack)
// keeps the tuple of an idle connection fresh. A reset on any other tuple
// answers a segment someone else made up and is dropped.
//
// gVisor (mode: gvisor) is left alone, as are the other outbounds sharing
// IPStackOption (masque, zerotier). The logic lives in this file, so the
// upstream files only carry the option field and, in wireguard.go and
// openvpn.go, a call of forkNewIPStack where newIPStack was called.

const (
	// silentTCPIdleTimeout is how long a connection may send nothing before
	// its resets are no longer let through. It is far above the keepalive
	// cadence of the stack's connections.
	silentTCPIdleTimeout = 3 * time.Minute
	// silentTCPSweepInterval is how often idle tuples are swept out.
	silentTCPSweepInterval = 30 * time.Second
	// silentTCPFullSweepInterval is how often a full table may sweep out of
	// turn to make room: each sweep walks the whole table under the lock.
	silentTCPFullSweepInterval = time.Second
	// silentTCPMaxConns bounds the tuple table (about 64 bytes a tuple).
	silentTCPMaxConns = 1 << 17
)

const (
	ipProtocolICMPv4 = 1
	ipProtocolIGMP   = 2
	ipProtocolTCP    = 6
	ipProtocolICMPv6 = 58

	icmpv4TypeEchoRequest = 8
	icmpv6TypeEchoRequest = 128

	tcpFlagRST = 0x04
)

// forkNewIPStack creates the IP stack of a wireguard or openvpn outbound:
// newIPStack, wrapped in the silent filter when the option asks for it. Both
// outbounds call it in place of newIPStack; TestSilentIPStackProductionHooks
// checks that no other path creates their stack.
func forkNewIPStack(option IPStackOption, localAddresses []netip.Prefix, mtu uint32) (ipStack, error) {
	stack, err := newIPStack(option, localAddresses, mtu)
	if err != nil {
		return nil, err
	}
	return forkSilentIPStack(option, stack), nil
}

// forkSilentIPStack wraps a mihomo IP stack in the silent filter when the
// option asks for it. Any other stack (gVisor) is returned unchanged.
func forkSilentIPStack(option IPStackOption, stack ipStack) ipStack {
	if !option.Silent {
		return stack
	}
	if _, ok := stack.(*mipstack.Stack); !ok {
		return stack
	}
	return newSilentIPStack(stack)
}

type silentTCPKey struct {
	local, remote [16]byte
	localPort     uint16
	remotePort    uint16
}

type silentIPStack struct {
	ipStack

	epoch time.Time // monotonic base of the tuple times, immune to clock steps

	mu        sync.Mutex
	conns     map[silentTCPKey]time.Duration // last segment sent, since epoch
	maxConns  int
	lastSweep time.Duration
	warnedCap bool
}

func newSilentIPStack(stack ipStack) *silentIPStack {
	return &silentIPStack{
		ipStack:  stack,
		epoch:    time.Now(),
		conns:    make(map[silentTCPKey]time.Duration),
		maxConns: silentTCPMaxConns,
	}
}

// Read returns the packets the stack sends into the tunnel, without those the
// silent mode withholds. Kept packets are moved to the front of buffers, so the
// caller sees an ordinary batch. It never returns zero packets without an error:
// when a whole batch is withheld, it reads again.
func (s *silentIPStack) Read(buffers [][]byte, sizes []int, offset int) (int, error) {
	for {
		n, err := s.ipStack.Read(buffers, sizes, offset)
		if n > 0 {
			n = s.filterOutbound(buffers, sizes, offset, n)
		}
		if n > 0 || err != nil {
			return n, err
		}
	}
}

func (s *silentIPStack) filterOutbound(buffers [][]byte, sizes []int, offset, n int) int {
	now := time.Since(s.epoch)
	s.mu.Lock()
	defer s.mu.Unlock()
	if now-s.lastSweep >= silentTCPSweepInterval {
		s.sweepLocked(now)
	}
	kept := 0
	for i := 0; i < n; i++ {
		packet := buffers[i][offset : offset+sizes[i]]
		if !s.allowOutboundLocked(packet, now) {
			continue
		}
		if kept != i {
			// Callers hand in equally sized buffers; the check only keeps an
			// odd caller from a panic, at the cost of that packet.
			if len(buffers[kept])-offset < len(packet) {
				continue
			}
			sizes[kept] = copy(buffers[kept][offset:], packet)
		}
		kept++
	}
	return kept
}

func (s *silentIPStack) allowOutboundLocked(packet []byte, now time.Duration) bool {
	p, ok := parseSilentPacket(packet)
	if !ok || !p.firstFragment {
		// Not a packet this filter understands, or a later fragment: the
		// stack only fragments what this side sends (a large Echo Request,
		// say), never an answer, as those fit in one packet.
		return true
	}
	switch p.protocol {
	case ipProtocolICMPv4:
		return len(p.transport) > 0 && p.transport[0] == icmpv4TypeEchoRequest
	case ipProtocolICMPv6:
		return len(p.transport) > 0 && p.transport[0] == icmpv6TypeEchoRequest
	case ipProtocolIGMP:
		return false
	case ipProtocolTCP:
		return s.allowTCPLocked(p, now)
	default:
		return true
	}
}

func (s *silentIPStack) allowTCPLocked(p silentPacket, now time.Duration) bool {
	if len(p.transport) < 14 {
		return true
	}
	key := silentTCPKey{
		local:      p.source.As16(),
		remote:     p.destination.As16(),
		localPort:  binary.BigEndian.Uint16(p.transport[0:2]),
		remotePort: binary.BigEndian.Uint16(p.transport[2:4]),
	}
	if p.transport[13]&tcpFlagRST != 0 {
		// Compared here rather than left to the sweep, which may be up to
		// silentTCPSweepInterval late.
		last, known := s.conns[key]
		return known && now-last <= silentTCPIdleTimeout
	}
	if _, known := s.conns[key]; !known && len(s.conns) >= s.maxConns {
		if now-s.lastSweep >= silentTCPFullSweepInterval {
			s.sweepLocked(now)
		}
		if len(s.conns) >= s.maxConns {
			if !s.warnedCap {
				s.warnedCap = true
				log.Warnln("[IPStack] silent: more than %d TCP connections, resets of the newest ones are withheld", s.maxConns)
			}
			return true
		}
	}
	s.conns[key] = now
	return true
}

func (s *silentIPStack) sweepLocked(now time.Duration) {
	s.lastSweep = now
	for key, last := range s.conns {
		if now-last > silentTCPIdleTimeout {
			delete(s.conns, key)
		}
	}
}

// Write hands the packets coming from the tunnel to the stack, without ICMP and
// ICMPv6 Echo Requests. It reports every packet as consumed, as the stack does
// for packets it drops itself.
func (s *silentIPStack) Write(buffers [][]byte, offset int) (int, error) {
	first := -1
	for i, buffer := range buffers {
		if isSilentEchoRequest(buffer[offset:]) {
			first = i
			break
		}
	}
	if first < 0 {
		return s.ipStack.Write(buffers, offset)
	}
	// Only a batch holding an Echo Request takes this slower path.
	kept := make([][]byte, 0, len(buffers)-1)
	index := make([]int, 0, len(buffers)-1)
	for i, buffer := range buffers {
		if i == first || (i > first && isSilentEchoRequest(buffer[offset:])) {
			continue
		}
		kept = append(kept, buffer)
		index = append(index, i)
	}
	if len(kept) == 0 {
		return len(buffers), nil
	}
	n, err := s.ipStack.Write(kept, offset)
	if err != nil && n < len(kept) {
		// Everything before the first packet the stack did not take was
		// either taken or dropped here.
		return index[n], err
	}
	return len(buffers), err
}

func isSilentEchoRequest(packet []byte) bool {
	p, ok := parseSilentPacket(packet)
	if !ok || !p.firstFragment || len(p.transport) == 0 {
		return false
	}
	switch p.protocol {
	case ipProtocolICMPv4:
		return p.transport[0] == icmpv4TypeEchoRequest
	case ipProtocolICMPv6:
		return p.transport[0] == icmpv6TypeEchoRequest
	default:
		return false
	}
}

type silentPacket struct {
	source, destination netip.Addr
	protocol            byte
	// firstFragment is true for an unfragmented packet or the first
	// fragment, the only ones whose transport starts with its header.
	firstFragment bool
	transport     []byte
}

// parseSilentPacket finds the transport protocol and header of an IPv4 or IPv6
// packet, walking the IPv6 extension headers. It reports false for a packet it
// cannot make sense of.
func parseSilentPacket(packet []byte) (p silentPacket, ok bool) {
	if len(packet) == 0 {
		return p, false
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return p, false
		}
		headerLength := int(packet[0]&0x0f) * 4
		totalLength := int(binary.BigEndian.Uint16(packet[2:4]))
		if headerLength < 20 || totalLength < headerLength || totalLength > len(packet) {
			return p, false
		}
		p.source = netip.AddrFrom4([4]byte(packet[12:16]))
		p.destination = netip.AddrFrom4([4]byte(packet[16:20]))
		p.protocol = packet[9]
		p.firstFragment = binary.BigEndian.Uint16(packet[6:8])&0x1fff == 0
		p.transport = packet[headerLength:totalLength]
		return p, true
	case 6:
		if len(packet) < 40 {
			return p, false
		}
		end := 40 + int(binary.BigEndian.Uint16(packet[4:6]))
		if end > len(packet) {
			return p, false
		}
		p.source = netip.AddrFrom16([16]byte(packet[8:24]))
		p.destination = netip.AddrFrom16([16]byte(packet[24:40]))
		p.firstFragment = true
		next := packet[6]
		rest := packet[40:end]
		for {
			switch next {
			case 0, 43, 60: // Hop-by-Hop Options, Routing, Destination Options
				if len(rest) < 8 {
					return p, false
				}
				length := (int(rest[1]) + 1) * 8
				if length > len(rest) {
					return p, false
				}
				next, rest = rest[0], rest[length:]
			case 51: // Authentication Header
				if len(rest) < 8 {
					return p, false
				}
				length := (int(rest[1]) + 2) * 4
				if length > len(rest) {
					return p, false
				}
				next, rest = rest[0], rest[length:]
			case 44: // Fragment
				if len(rest) < 8 {
					return p, false
				}
				if binary.BigEndian.Uint16(rest[2:4])>>3 != 0 {
					// A later fragment: the rest is fragment data.
					p.firstFragment = false
					p.protocol, p.transport = rest[0], rest[8:]
					return p, true
				}
				next, rest = rest[0], rest[8:]
			default:
				p.protocol, p.transport = next, rest
				return p, true
			}
		}
	default:
		return p, false
	}
}
