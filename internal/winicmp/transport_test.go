package winicmp

import (
	"bytes"
	"net"
	"testing"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func TestInnerEchoIPv4(t *testing.T) {
	data := quoted4(7, 9, net.ParseIP("192.168.1.10"), net.ParseIP("8.8.8.8"))
	m := &icmp.Message{Type: ipv4.ICMPTypeTimeExceeded, Body: &icmp.TimeExceeded{Data: data}}
	id, seq, src, dst, ok := InnerEcho(m, IPv4)
	if !ok || id != 7 || seq != 9 {
		t.Fatalf("id=%d seq=%d ok=%v", id, seq, ok)
	}
	if !src.Equal(net.ParseIP("192.168.1.10")) || !dst.Equal(net.ParseIP("8.8.8.8")) {
		t.Fatalf("src=%v dst=%v", src, dst)
	}
}

func TestInnerEchoIPv6(t *testing.T) {
	data := quoted6(7, 9, net.ParseIP("2001:db8::10"), net.ParseIP("2001:db8::1"))
	m := &icmp.Message{Type: ipv6.ICMPTypeTimeExceeded, Body: &icmp.TimeExceeded{Data: data}}
	id, seq, src, dst, ok := InnerEcho(m, IPv6)
	if !ok || id != 7 || seq != 9 {
		t.Fatalf("id=%d seq=%d ok=%v", id, seq, ok)
	}
	if !src.Equal(net.ParseIP("2001:db8::10")) || !dst.Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("src=%v dst=%v", src, dst)
	}
}

func TestEchoMarshalChecksum(t *testing.T) {
	m := &icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: 1, Seq: 2, Data: []byte("abcdefghijklmnopqrstuvwabcdefghi")}}
	b, err := m.Marshal(nil)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := icmp.ParseMessage(1, b)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := parsed.Body.(*icmp.Echo)
	if !ok || e.ID != 1 || e.Seq != 2 || !bytes.Equal(e.Data, []byte("abcdefghijklmnopqrstuvwabcdefghi")) {
		t.Fatalf("parsed = %+v", parsed)
	}
}

func TestUnreachableText(t *testing.T) {
	if got := UnreachableText(IPv4, 1); got != "Destination host unreachable." {
		t.Fatalf("v4 code 1 = %q", got)
	}
	if got := UnreachableText(IPv6, 3); got != "Address unreachable." {
		t.Fatalf("v6 code 3 = %q", got)
	}
}

func quoted4(id, seq int, src, dst net.IP) []byte {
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

func quoted6(id, seq int, src, dst net.IP) []byte {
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
