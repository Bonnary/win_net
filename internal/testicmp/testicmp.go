// Package testicmp provides a scripted winicmp.Transport for output tests.
package testicmp

import (
	"net"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"win_net/internal/winicmp"
)

type Reply struct {
	Packet *winicmp.Packet
	Err    error
}

type Sent struct {
	TTL     int
	ID      int
	Seq     int
	Payload []byte
}

type Transport struct {
	TTL    int
	OnSend func(ttl, id, seq int, payload []byte)
	Queue  []Reply
	Sent   []Sent
	Closed bool
}

func (t *Transport) Send(dst *net.IPAddr, id, seq int, payload []byte) error {
	t.Sent = append(t.Sent, Sent{TTL: t.TTL, ID: id, Seq: seq, Payload: append([]byte(nil), payload...)})
	if t.OnSend != nil {
		t.OnSend(t.TTL, id, seq, payload)
	}
	return nil
}

func (t *Transport) Receive(timeout time.Duration) (*winicmp.Packet, error) {
	if len(t.Queue) == 0 {
		return nil, winicmp.ErrTimeout
	}
	r := t.Queue[0]
	t.Queue = t.Queue[1:]
	if r.Err != nil {
		return nil, r.Err
	}
	return r.Packet, nil
}

func (t *Transport) SetTTL(ttl int) error { t.TTL = ttl; return nil }
func (t *Transport) SetDF() error         { return nil }
func (t *Transport) Close() error         { t.Closed = true; return nil }

func EchoReply(fam winicmp.Family, id, seq, ttl int, data []byte) *winicmp.Packet {
	var typ icmp.Type
	if fam == winicmp.IPv4 {
		typ = ipv4.ICMPTypeEchoReply
	} else {
		typ = ipv6.ICMPTypeEchoReply
	}
	return &winicmp.Packet{
		Msg: &icmp.Message{Type: typ, Code: 0, Body: &icmp.Echo{ID: id, Seq: seq, Data: data}},
		Src: &net.IPAddr{IP: nil},
		TTL: ttl,
	}
}

func EchoReplyFrom(fam winicmp.Family, src net.IP, id, seq, ttl int, data []byte) *winicmp.Packet {
	p := EchoReply(fam, id, seq, ttl, data)
	p.Src = &net.IPAddr{IP: src}
	return p
}

func TimeExceeded(fam winicmp.Family, router net.IP, id, seq int, probeSrc, probeDst net.IP) *winicmp.Packet {
	var typ icmp.Type
	if fam == winicmp.IPv4 {
		typ = ipv4.ICMPTypeTimeExceeded
	} else {
		typ = ipv6.ICMPTypeTimeExceeded
	}
	return &winicmp.Packet{
		Msg: &icmp.Message{Type: typ, Code: 0, Body: &icmp.TimeExceeded{Data: quoted(fam, id, seq, probeSrc, probeDst)}},
		Src: &net.IPAddr{IP: router},
		TTL: 64,
	}
}

func DstUnreach(fam winicmp.Family, router net.IP, code, id, seq int, probeSrc, probeDst net.IP) *winicmp.Packet {
	var typ icmp.Type
	if fam == winicmp.IPv4 {
		typ = ipv4.ICMPTypeDestinationUnreachable
	} else {
		typ = ipv6.ICMPTypeDestinationUnreachable
	}
	return &winicmp.Packet{
		Msg: &icmp.Message{Type: typ, Code: code, Body: &icmp.DstUnreach{Data: quoted(fam, id, seq, probeSrc, probeDst)}},
		Src: &net.IPAddr{IP: router},
		TTL: 64,
	}
}

func quoted(fam winicmp.Family, id, seq int, src, dst net.IP) []byte {
	if fam == winicmp.IPv4 {
		h := make([]byte, 20)
		h[0] = 0x45
		h[2], h[3] = 0, 28
		h[8] = 64
		h[9] = 1
		copy(h[12:16], src.To4())
		copy(h[16:20], dst.To4())
		inner := make([]byte, 8)
		inner[0] = 8
		inner[4] = byte(id >> 8)
		inner[5] = byte(id)
		inner[6] = byte(seq >> 8)
		inner[7] = byte(seq)
		return append(h, inner...)
	}
	h := make([]byte, 40)
	h[0] = 0x60
	h[4], h[5] = 0, 8
	h[6] = 58
	h[7] = 64
	copy(h[8:24], src.To16())
	copy(h[24:40], dst.To16())
	inner := make([]byte, 8)
	inner[0] = 128
	inner[4] = byte(id >> 8)
	inner[5] = byte(id)
	inner[6] = byte(seq >> 8)
	inner[7] = byte(seq)
	return append(h, inner...)
}
