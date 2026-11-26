package winping

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"win_net/internal/testicmp"
	"win_net/internal/winicmp"
)

func target4(s string) *winicmp.Target {
	return &winicmp.Target{Input: s, IP: &net.IPAddr{IP: net.ParseIP(s)}, Family: winicmp.IPv4, Literal: true}
}

func target6(s string) *winicmp.Target {
	return &winicmp.Target{Input: s, IP: &net.IPAddr{IP: net.ParseIP(s)}, Family: winicmp.IPv6, Literal: true}
}

func testOptions(count uint32, size int) Options {
	return Options{Count: count, Size: size, Timeout: 50 * time.Millisecond, Interval: 0, TTL: 128}
}

func TestIPv4Output(t *testing.T) {
	tr := &testicmp.Transport{}
	tr.OnSend = func(ttl, id, seq int, payload []byte) {
		tr.Queue = append(tr.Queue, testicmp.Reply{
			Packet: testicmp.EchoReplyFrom(winicmp.IPv4, net.ParseIP("192.168.1.1"), id, seq, 255, payload),
		})
	}
	var out bytes.Buffer
	code := Run(context.Background(), target4("192.168.1.1"), testOptions(4, 32), &out, tr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	want := "" +
		"Pinging 192.168.1.1 with 32 bytes of data:\n" +
		"Reply from 192.168.1.1: bytes=32 time<1ms TTL=255\n" +
		"Reply from 192.168.1.1: bytes=32 time<1ms TTL=255\n" +
		"Reply from 192.168.1.1: bytes=32 time<1ms TTL=255\n" +
		"Reply from 192.168.1.1: bytes=32 time<1ms TTL=255\n" +
		"\n" +
		"Ping statistics for 192.168.1.1:\n" +
		"    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),\n" +
		"Approximate round trip times in milli-seconds:\n" +
		"    Minimum = 0ms, Maximum = 0ms, Average = 0ms\n"
	if out.String() != want {
		t.Fatalf("output mismatch\n--- got ---\n%s\n--- want ---\n%s", out.String(), want)
	}
	if len(tr.Sent[0].Payload) != 32 || string(tr.Sent[0].Payload) != "abcdefghijklmnopqrstuvwabcdefghi" {
		t.Fatalf("payload = %q", tr.Sent[0].Payload)
	}
}

func TestIPv6Output(t *testing.T) {
	tr := &testicmp.Transport{}
	tr.OnSend = func(ttl, id, seq int, payload []byte) {
		tr.Queue = append(tr.Queue, testicmp.Reply{
			Packet: testicmp.EchoReplyFrom(winicmp.IPv6, net.ParseIP("2001:db8::1"), id, seq, 64, payload),
		})
	}
	var out bytes.Buffer
	code := Run(context.Background(), target6("2001:db8::1"), testOptions(2, 32), &out, tr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	want := "" +
		"Pinging 2001:db8::1 with 32 bytes of data:\n" +
		"Reply from 2001:db8::1: time<1ms\n" +
		"Reply from 2001:db8::1: time<1ms\n" +
		"\n" +
		"Ping statistics for 2001:db8::1:\n" +
		"    Packets: Sent = 2, Received = 2, Lost = 0 (0% loss),\n" +
		"Approximate round trip times in milli-seconds:\n" +
		"    Minimum = 0ms, Maximum = 0ms, Average = 0ms\n"
	if out.String() != want {
		t.Fatalf("output mismatch\n--- got ---\n%s\n--- want ---\n%s", out.String(), want)
	}
}

func TestTimeoutOutput(t *testing.T) {
	tr := &testicmp.Transport{}
	var out bytes.Buffer
	code := Run(context.Background(), target4("192.0.2.1"), testOptions(4, 32), &out, tr)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	want := "" +
		"Pinging 192.0.2.1 with 32 bytes of data:\n" +
		"Request timed out.\n" +
		"Request timed out.\n" +
		"Request timed out.\n" +
		"Request timed out.\n" +
		"\n" +
		"Ping statistics for 192.0.2.1:\n" +
		"    Packets: Sent = 4, Received = 0, Lost = 4 (100% loss),\n"
	if out.String() != want {
		t.Fatalf("output mismatch\n--- got ---\n%s\n--- want ---\n%s", out.String(), want)
	}
}

func TestUnreachableOutput(t *testing.T) {
	tr := &testicmp.Transport{}
	tr.OnSend = func(ttl, id, seq int, payload []byte) {
		tr.Queue = append(tr.Queue, testicmp.Reply{
			Packet: testicmp.DstUnreach(winicmp.IPv4, net.ParseIP("192.168.1.1"), 1, id, seq, net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.1")),
		})
	}
	var out bytes.Buffer
	code := Run(context.Background(), target4("192.0.2.1"), testOptions(2, 32), &out, tr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	want := "" +
		"Pinging 192.0.2.1 with 32 bytes of data:\n" +
		"Reply from 192.168.1.1: Destination host unreachable.\n" +
		"Reply from 192.168.1.1: Destination host unreachable.\n" +
		"\n" +
		"Ping statistics for 192.0.2.1:\n" +
		"    Packets: Sent = 2, Received = 2, Lost = 0 (0% loss),\n"
	if out.String() != want {
		t.Fatalf("output mismatch\n--- got ---\n%s\n--- want ---\n%s", out.String(), want)
	}
}

func TestParseAttachedAndSeparateValues(t *testing.T) {
	opts, err := Parse([]string{"-n", "2", "-l100", "-w", "1500", "-i", "64", "-4", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if opts.Count != 2 || opts.Size != 100 || opts.Timeout != 1500*time.Millisecond || opts.TTL != 64 || opts.Family != winicmp.IPv4 {
		t.Fatalf("unexpected options: %+v", opts)
	}
}

func TestParseCaseSensitiveR(t *testing.T) {
	opts, err := Parse([]string{"-R", "::1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.Unsupported) != 1 || opts.Unsupported[0] != "-R" {
		t.Fatalf("unsupported = %v", opts.Unsupported)
	}
	if _, err := Parse([]string{"-r", "4", "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse([]string{"-N", "4", "127.0.0.1"}); err == nil {
		t.Fatal("uppercase -N should be a bad option")
	}
}

func TestParseErrors(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"-q", "127.0.0.1"}, "Bad option -q."},
		{[]string{"-i", "0", "127.0.0.1"}, "Bad value for option -i, valid range is from 1 to 255."},
		{[]string{"-l", "65501", "127.0.0.1"}, "Bad value for option -l, valid range is from 0 to 65500."},
		{[]string{"-n", "0", "127.0.0.1"}, "Bad value for option -n, valid range is from 1 to 4294967295."},
	}
	for _, c := range cases {
		_, err := Parse(c.args)
		if err == nil || err.Error() != c.want {
			t.Fatalf("Parse(%v) = %v, want %q", c.args, err, c.want)
		}
	}
}

func TestParseHelpAndNoTarget(t *testing.T) {
	if _, err := Parse([]string{"-?"}); err != ErrHelp {
		t.Fatalf("help err = %v", err)
	}
	if _, err := Parse(nil); err != ErrNoTarget {
		t.Fatalf("no target err = %v", err)
	}
}

func TestParseInfinite(t *testing.T) {
	opts, err := Parse([]string{"-t", "-a", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if opts.Count != 0 || !opts.Resolve {
		t.Fatalf("unexpected options: %+v", opts)
	}
}

func TestReplyLabelDoesNotBreakOutput(t *testing.T) {
	tr := &testicmp.Transport{}
	tr.OnSend = func(ttl, id, seq int, payload []byte) {
		tr.Queue = append(tr.Queue, testicmp.Reply{
			Packet: testicmp.EchoReplyFrom(winicmp.IPv4, net.ParseIP("127.0.0.1"), id, seq, 128, payload),
		})
	}
	var out bytes.Buffer
	opts := testOptions(1, 0)
	code := Run(context.Background(), target4("127.0.0.1"), opts, &out, tr)
	if code != 0 {
		t.Fatalf("exit code = %d", code)
	}
	if !strings.Contains(out.String(), "bytes=0 time<1ms TTL=128") {
		t.Fatalf("unexpected output:\n%s", out.String())
	}
}
