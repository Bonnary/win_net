package winicmp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

type Family int

const (
	IPv4 Family = 4
	IPv6 Family = 6
)

var ErrTimeout = errors.New("icmp receive timeout")

// Packet is one ICMP message delivered to the caller.
type Packet struct {
	Msg *icmp.Message
	Src *net.IPAddr
	TTL int
}

// Transport is the narrow surface the ping/tracert logic needs. Tests provide
// scripted implementations.
type Transport interface {
	Send(dst *net.IPAddr, id, seq int, payload []byte) error
	Receive(timeout time.Duration) (*Packet, error)
	SetTTL(ttl int) error
	SetDF() error
	Close() error
}

type rawTransport struct {
	fam Family
	pc  net.PacketConn
	ipc *net.IPConn
	p4  *ipv4.PacketConn
	p6  *ipv6.PacketConn
}

// Open creates a raw ICMP socket. CAP_NET_RAW (or root) is required.
func Open(fam Family, src *net.IPAddr, ttl int) (Transport, error) {
	network := "ip4:icmp"
	bind := "0.0.0.0"
	if fam == IPv6 {
		network = "ip6:ipv6-icmp"
		bind = "::"
	}
	if src != nil {
		bind = src.String()
	}
	pc, err := net.ListenPacket(network, bind)
	if err != nil {
		return nil, err
	}
	t := &rawTransport{fam: fam, pc: pc, ipc: pc.(*net.IPConn)}
	if fam == IPv4 {
		t.p4 = ipv4.NewPacketConn(pc)
		if err := t.p4.SetControlMessage(ipv4.FlagTTL|ipv4.FlagSrc|ipv4.FlagDst, true); err != nil {
			pc.Close()
			return nil, err
		}
		if err := t.p4.SetTTL(ttl); err != nil {
			pc.Close()
			return nil, err
		}
	} else {
		t.p6 = ipv6.NewPacketConn(pc)
		if err := t.p6.SetControlMessage(ipv6.FlagHopLimit|ipv6.FlagSrc|ipv6.FlagDst, true); err != nil {
			pc.Close()
			return nil, err
		}
		if err := t.p6.SetHopLimit(ttl); err != nil {
			pc.Close()
			return nil, err
		}
	}
	return t, nil
}

func (t *rawTransport) SetTTL(ttl int) error {
	if t.fam == IPv4 {
		return t.p4.SetTTL(ttl)
	}
	return t.p6.SetHopLimit(ttl)
}

func (t *rawTransport) SetDF() error {
	if t.fam != IPv4 {
		return nil
	}
	raw, err := t.ipc.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
	}); err != nil {
		return err
	}
	return serr
}

func (t *rawTransport) Close() error {
	return t.pc.Close()
}

func (t *rawTransport) Send(dst *net.IPAddr, id, seq int, payload []byte) error {
	var typ icmp.Type
	if t.fam == IPv4 {
		typ = ipv4.ICMPTypeEcho
	} else {
		typ = ipv6.ICMPTypeEchoRequest
	}
	m := icmp.Message{
		Type: typ,
		Code: 0,
		Body: &icmp.Echo{ID: id & 0xffff, Seq: seq & 0xffff, Data: payload},
	}
	b, err := m.Marshal(nil)
	if err != nil {
		return err
	}
	_, err = t.pc.WriteTo(b, dst)
	return err
}

func (t *rawTransport) Receive(timeout time.Duration) (*Packet, error) {
	if timeout <= 0 {
		timeout = time.Nanosecond
	}
	if err := t.pc.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	buf := make([]byte, 65536)
	var (
		n     int
		src   net.Addr
		ttl   int
		err   error
		proto int
	)
	if t.fam == IPv4 {
		var cm *ipv4.ControlMessage
		n, cm, src, err = t.p4.ReadFrom(buf)
		if cm != nil {
			ttl = cm.TTL
		}
		proto = 1
	} else {
		var cm *ipv6.ControlMessage
		n, cm, src, err = t.p6.ReadFrom(buf)
		if cm != nil {
			ttl = cm.HopLimit
		}
		proto = 58
	}
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil, ErrTimeout
		}
		return nil, err
	}
	msg, err := icmp.ParseMessage(proto, buf[:n])
	if err != nil {
		return nil, err
	}
	ipaddr, ok := src.(*net.IPAddr)
	if !ok {
		return nil, fmt.Errorf("unexpected reply address %T", src)
	}
	return &Packet{Msg: msg, Src: ipaddr, TTL: ttl}, nil
}

// IsEchoReply reports whether m is an ICMP echo reply.
func IsEchoReply(m *icmp.Message) bool {
	switch m.Type {
	case ipv4.ICMPTypeEchoReply, ipv6.ICMPTypeEchoReply:
		return true
	default:
		return false
	}
}

// IsTimeExceeded reports whether m is an ICMP time-exceeded message.
func IsTimeExceeded(m *icmp.Message) bool {
	switch m.Type {
	case ipv4.ICMPTypeTimeExceeded, ipv6.ICMPTypeTimeExceeded:
		return true
	default:
		return false
	}
}

// IsDstUnreach reports whether m is an ICMP destination-unreachable message.
func IsDstUnreach(m *icmp.Message) bool {
	switch m.Type {
	case ipv4.ICMPTypeDestinationUnreachable, ipv6.ICMPTypeDestinationUnreachable:
		return true
	default:
		return false
	}
}

// EchoFields returns the identifier and sequence of an echo body.
func EchoFields(m *icmp.Message) (id, seq int, ok bool) {
	e, ok := m.Body.(*icmp.Echo)
	if !ok {
		return 0, 0, false
	}
	return e.ID, e.Seq, true
}

// InnerEcho extracts the identifier and sequence from the original datagram
// quoted by a Time Exceeded or Destination Unreachable message.
func InnerEcho(m *icmp.Message, fam Family) (id, seq int, src, dst net.IP, ok bool) {
	var data []byte
	switch b := m.Body.(type) {
	case *icmp.TimeExceeded:
		data = b.Data
	case *icmp.DstUnreach:
		data = b.Data
	default:
		return 0, 0, nil, nil, false
	}
	if fam == IPv4 {
		h, err := icmp.ParseIPv4Header(data)
		if err != nil || h.Protocol != 1 || len(data) < h.Len+8 {
			return 0, 0, nil, nil, false
		}
		inner := data[h.Len:]
		return int(binary.BigEndian.Uint16(inner[4:6])), int(binary.BigEndian.Uint16(inner[6:8])), h.Src, h.Dst, true
	}
	h, err := ipv6.ParseHeader(data)
	if err != nil || h.NextHeader != 58 || len(data) < ipv6.HeaderLen+8 {
		return 0, 0, nil, nil, false
	}
	inner := data[ipv6.HeaderLen:]
	return int(binary.BigEndian.Uint16(inner[4:6])), int(binary.BigEndian.Uint16(inner[6:8])), h.Src, h.Dst, true
}

// UnreachableText maps an ICMP destination-unreachable code to the Windows
// English text.
func UnreachableText(fam Family, code int) string {
	if fam == IPv4 {
		switch code {
		case 0:
			return "Destination net unreachable."
		case 1:
			return "Destination host unreachable."
		case 2:
			return "Destination protocol unreachable."
		case 3:
			return "Destination port unreachable."
		case 4:
			return "Fragmentation needed."
		case 5:
			return "Source route failed."
		case 9:
			return "Destination network administratively prohibited."
		case 10:
			return "Destination host administratively prohibited."
		case 13:
			return "Communication administratively prohibited."
		default:
			return "Destination unreachable."
		}
	}
	switch code {
	case 0:
		return "No route to destination."
	case 1:
		return "Communication with destination administratively prohibited."
	case 3:
		return "Address unreachable."
	case 4:
		return "Port unreachable."
	default:
		return "Destination unreachable."
	}
}
