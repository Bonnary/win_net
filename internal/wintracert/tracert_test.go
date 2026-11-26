package wintracert

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"win_net/internal/testicmp"
	"win_net/internal/winicmp"
)

func target4(s string) *winicmp.Target {
	return &winicmp.Target{Input: s, IP: &net.IPAddr{IP: net.ParseIP(s)}, Family: winicmp.IPv4, Literal: true}
}

func options(maxHops int) Options {
	return Options{MaxHops: maxHops, Timeout: 50 * time.Millisecond, ResolveNames: false}
}

func TestTracertOutput(t *testing.T) {
	tr := &testicmp.Transport{}
	tr.OnSend = func(ttl, id, seq int, payload []byte) {
		switch ttl {
		case 1:
			tr.Queue = append(tr.Queue, testicmp.Reply{
				Packet: testicmp.TimeExceeded(winicmp.IPv4, net.ParseIP("192.168.1.1"), id, seq, net.ParseIP("192.168.1.10"), net.ParseIP("8.8.8.8")),
			})
		case 2:
			tr.Queue = append(tr.Queue, testicmp.Reply{
				Packet: testicmp.EchoReplyFrom(winicmp.IPv4, net.ParseIP("8.8.8.8"), id, seq, 117, payload),
			})
		}
	}
	var out bytes.Buffer
	code := Run(context.Background(), target4("8.8.8.8"), options(30), &out, tr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	want := "" +
		"Tracing route to 8.8.8.8 over a maximum of 30 hops\n" +
		"\n" +
		" 1    <1 ms    <1 ms    <1 ms  192.168.1.1\n" +
		" 2    <1 ms    <1 ms    <1 ms  8.8.8.8\n" +
		"\n" +
		"Trace complete.\n"
	if out.String() != want {
		t.Fatalf("output mismatch\n--- got ---\n%s\n--- want ---\n%s", out.String(), want)
	}
	if len(tr.Sent[0].Payload) != 64 {
		t.Fatalf("payload length = %d, want 64", len(tr.Sent[0].Payload))
	}
}

func TestTracertTimeoutColumns(t *testing.T) {
	tr := &testicmp.Transport{}
	var out bytes.Buffer
	code := Run(context.Background(), target4("8.8.8.8"), options(2), &out, tr)
	if code != 0 {
		t.Fatalf("exit code = %d", code)
	}
	want := "" +
		"Tracing route to 8.8.8.8 over a maximum of 2 hops\n" +
		"\n" +
		" 1     *        *        *     Request timed out.\n" +
		" 2     *        *        *     Request timed out.\n" +
		"\n" +
		"Trace complete.\n"
	if out.String() != want {
		t.Fatalf("output mismatch\n--- got ---\n%s\n--- want ---\n%s", out.String(), want)
	}
}

func TestTracertUnreachable(t *testing.T) {
	tr := &testicmp.Transport{}
	tr.OnSend = func(ttl, id, seq int, payload []byte) {
		tr.Queue = append(tr.Queue, testicmp.Reply{
			Packet: testicmp.DstUnreach(winicmp.IPv4, net.ParseIP("64.100.0.1"), 1, id, seq, net.ParseIP("192.168.1.10"), net.ParseIP("8.8.8.8")),
		})
	}
	var out bytes.Buffer
	code := Run(context.Background(), target4("8.8.8.8"), options(30), &out, tr)
	if code != 0 {
		t.Fatalf("exit code = %d", code)
	}
	want := "" +
		"Tracing route to 8.8.8.8 over a maximum of 30 hops\n" +
		"\n" +
		" 1  64.100.0.1  reports: Destination host unreachable.\n" +
		"\n" +
		"Trace complete.\n"
	if out.String() != want {
		t.Fatalf("output mismatch\n--- got ---\n%s\n--- want ---\n%s", out.String(), want)
	}
}

func TestTracertHostnameHeader(t *testing.T) {
	tr := &testicmp.Transport{}
	tr.OnSend = func(ttl, id, seq int, payload []byte) {
		tr.Queue = append(tr.Queue, testicmp.Reply{
			Packet: testicmp.EchoReplyFrom(winicmp.IPv4, net.ParseIP("8.8.8.8"), id, seq, 117, payload),
		})
	}
	target := &winicmp.Target{Input: "dns.google", IP: &net.IPAddr{IP: net.ParseIP("8.8.8.8")}, Family: winicmp.IPv4, Literal: false}
	var out bytes.Buffer
	Run(context.Background(), target, options(1), &out, tr)
	wantPrefix := "Tracing route to dns.google [8.8.8.8]\nover a maximum of 1 hops:\n\n"
	if !bytes.HasPrefix(out.Bytes(), []byte(wantPrefix)) {
		t.Fatalf("output mismatch\n--- got ---\n%s\n--- want prefix ---\n%s", out.String(), wantPrefix)
	}
}

func TestParse(t *testing.T) {
	opts, err := Parse([]string{"-d", "-h", "5", "-w1000", "-4", "1.1.1.1"})
	if err != nil {
		t.Fatal(err)
	}
	if opts.MaxHops != 5 || opts.Timeout != time.Second || opts.ResolveNames || opts.Family != winicmp.IPv4 {
		t.Fatalf("unexpected options: %+v", opts)
	}
}

func TestParseErrors(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"-q", "1.1.1.1"}, "Bad option -q."},
		{[]string{"-h", "0", "1.1.1.1"}, "Bad value for option -h, valid range is from 1 to 255."},
		{[]string{"-s", "1.1.1.1"}, "Bad option -s."},
	}
	for _, c := range cases {
		_, err := Parse(c.args)
		if err == nil || err.Error() != c.want {
			t.Fatalf("Parse(%v) = %v, want %q", c.args, err, c.want)
		}
	}
	if _, err := Parse([]string{"-?"}); err != ErrHelp {
		t.Fatalf("help err = %v", err)
	}
	if _, err := Parse(nil); err != ErrNoTarget {
		t.Fatalf("no target err = %v", err)
	}
}
