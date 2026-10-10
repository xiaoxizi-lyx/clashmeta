package sniffer

// Tests for the fork-only sniffer.force-override-domain feature. They pin the
// behavior of the two hook sites in dispatcher.go, so a rebase that applies
// cleanly but silently drops or bypasses a hook is caught before release. The
// UDP hook is reached both by a single-packet sniffer and, as for QUIC, through
// the callback a multi-packet sniffer calls from DoSniff.

import (
	"bytes"
	"encoding/hex"
	"net"
	"net/netip"
	"testing"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/constant/sniffer"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// forceOverrideSniffer sniffs a fixed host out of any data on any port.
type forceOverrideSniffer struct {
	network C.NetWork
	host    string
}

func (s forceOverrideSniffer) SupportNetwork() C.NetWork        { return s.network }
func (s forceOverrideSniffer) SniffData([]byte) (string, error) { return s.host, nil }
func (forceOverrideSniffer) Protocol() string                   { return "force-override-test" }
func (forceOverrideSniffer) SupportPort(uint16) bool            { return true }

type forceOverrideMatcher string

func (m forceOverrideMatcher) MatchDomain(domain string) bool { return domain == string(m) }

// forceOverridePacket implements the only two methods UDPSniff reads.
type forceOverridePacket struct {
	C.PacketAdapter
	metadata *C.Metadata
}

func (p forceOverridePacket) Metadata() *C.Metadata { return p.metadata }
func (forceOverridePacket) Data() []byte            { return []byte{0} }

type forceOverrideTest struct {
	name         string
	overrideDest bool
	skip         []C.DomainMatcher
	force        []C.DomainMatcher
	wantSniffed  bool
	wantOverride bool
}

func forceOverrideTests(sniffed string) []forceOverrideTest {
	return []forceOverrideTest{
		{
			name:         "overrides the destination although override-destination is off",
			force:        []C.DomainMatcher{forceOverrideMatcher(sniffed)},
			wantSniffed:  true,
			wantOverride: true,
		},
		{
			name:        "leaves unlisted domains to override-destination",
			force:       []C.DomainMatcher{forceOverrideMatcher("other.example.com")},
			wantSniffed: true,
		},
		{
			name:         "keeps override-destination working for unlisted domains",
			overrideDest: true,
			wantSniffed:  true,
			wantOverride: true,
		},
		{
			name:  "skip-domain takes precedence",
			skip:  []C.DomainMatcher{forceOverrideMatcher(sniffed)},
			force: []C.DomainMatcher{forceOverrideMatcher(sniffed)},
		},
	}
}

func newForceOverrideDispatcher(t *testing.T, test forceOverrideTest, s sniffer.Sniffer) *Dispatcher {
	t.Helper()
	sd, err := NewDispatcher(&Config{
		Enable:              true,
		ParsePureIp:         true,
		SkipDomain:          test.skip,
		ForceOverrideDomain: test.force,
	})
	require.NoError(t, err)
	sd.sniffers = []configuredSniffer{{
		Sniffer: s,
		config:  SnifferConfig{OverrideDest: test.overrideDest},
	}}
	return sd
}

func assertForceOverride(t *testing.T, test forceOverrideTest, metadata *C.Metadata, sniffed string, dstIP netip.Addr) {
	t.Helper()
	if test.wantSniffed {
		assert.Equal(t, sniffed, metadata.SniffHost)
	} else {
		assert.Empty(t, metadata.SniffHost)
	}
	if test.wantOverride {
		assert.Equal(t, sniffed, metadata.Host)
		assert.False(t, metadata.DstIP.IsValid())
	} else {
		assert.Empty(t, metadata.Host)
		assert.Equal(t, dstIP, metadata.DstIP)
	}
}

func TestForceOverrideDomain(t *testing.T) {
	const sniffed = "forced.example.com"
	for _, test := range forceOverrideTests(sniffed) {
		for _, network := range []C.NetWork{C.TCP, C.UDP} {
			t.Run(network.String()+" "+test.name, func(t *testing.T) {
				sd := newForceOverrideDispatcher(t, test, forceOverrideSniffer{network: network, host: sniffed})
				dstIP := netip.MustParseAddr("192.0.2.1")
				metadata := &C.Metadata{NetWork: network, DstIP: dstIP, DstPort: 443}

				if network == C.TCP {
					client, server := net.Pipe()
					t.Cleanup(func() {
						_ = client.Close()
						_ = server.Close()
					})
					go func() { _, _ = client.Write([]byte{0}) }()
					assert.Equal(t, test.wantSniffed, sd.TCPSniff(N.NewBufferedConn(server), metadata))
				} else {
					sd.UDPSniff(forceOverridePacket{metadata: metadata}, nil)
				}
				assertForceOverride(t, test, metadata, sniffed, dstIP)
			})
		}
	}
}

// forceOverrideQUICInitial is the single-packet QUIC Initial of www.google.com
// from TestQUICHeaders in sniff_test.go.
const forceOverrideQUICInitial = "cd0000000108f1fb7bcc78aa5e7203a8f86400421531fe825b19541876db6c55c38890cd73149d267a084afee6087304095417a3033df6a81bbb71d8512e7a3e16df1e277cae5df3182cb214b8fe982ba3fdffbaa9ffec474547d55945f0fddbeadfb0b5243890b2fa3da45169e2bd34ec04b2e29382f48d612b28432a559757504d158e9e505407a77dd34f4b60b8d3b555ee85aacd6648686802f4de25e7216b19e54c5f78e8a5963380c742d861306db4c16e4f7fc94957aa50b9578a0b61f1e406b2ad5f0cd3cd271c4d99476409797b0c3cb3efec256118912d4b7e4fd79d9cb9016b6e5eaa4f5e57b637b217755daf8968a4092bed0ed5413f5d04904b3a61e4064f9211b2629e5b52a89c7b19f37a713e41e27743ea6dfa736dfa1bb0a4b2bc8c8dc632c6ce963493a20c550e6fdb2475213665e9a85cfc394da9cec0cf41f0c8abed3fc83be5245b2b5aa5e825d29349f721d30774ef5bf965b540f3d8d98febe20956b1fc8fa047e10e7d2f921c9c6622389e02322e80621a1cf5264e245b7276966eb02932584e3f7038bd36aa908766ad3fb98344025dec18670d6db43a1c5daac00937fce7b7c7d61ff4e6efd01a2bdee0ee183108b926393df4f3d74bbcbb015f240e7e346b7d01c41111a401225ce3b095ab4623a5836169bf9599eeca79d1d2e9b2202b5960a09211e978058d6fc0484eff3e91ce4649a5e3ba15b906d334cf66e28d9ff575406e1ae1ac2febafd72870b6f5d58fc5fb949cb1f40feb7c1d9ce5e71b"

// TestForceOverrideDomainQUIC takes the real QUIC path: UDPSniff wraps the
// sender, the Initial goes through Send, and DoSniff changes the metadata
// through the dispatcher's replaceDomain callback, where the fork hook sits.
func TestForceOverrideDomainQUIC(t *testing.T) {
	const sniffed = "www.google.com"
	initial, err := hex.DecodeString(forceOverrideQUICInitial)
	require.NoError(t, err)
	for _, test := range forceOverrideTests(sniffed) {
		t.Run(test.name, func(t *testing.T) {
			quic, err := NewQUICSniffer(SnifferConfig{})
			require.NoError(t, err)
			sd := newForceOverrideDispatcher(t, test, quic)
			dstIP := netip.MustParseAddr("192.0.2.1")
			metadata := &C.Metadata{NetWork: C.UDP, DstIP: dstIP, DstPort: 443}
			first := C.NewPacketAdapter(&fakeUDPPacket{data: bytes.Clone(initial), data2: bytes.Clone(initial)}, metadata)

			sender := sd.UDPSniff(first, &fakeSender{})
			require.IsType(t, &quicPacketSender{}, sender)
			sender.Send(first)
			require.NoError(t, sender.DoSniff(metadata))
			assertForceOverride(t, test, metadata, sniffed, dstIP)
		})
	}
}
