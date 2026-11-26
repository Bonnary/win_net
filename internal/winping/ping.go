package winping

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/icmp"

	"win_net/internal/winicmp"
	"win_net/internal/wintext"
)

const (
	DefaultCount    = 4
	DefaultSize     = 32
	DefaultTimeout  = 4000 * time.Millisecond
	DefaultInterval = 1000 * time.Millisecond
	DefaultTTL      = 128
)

type Options struct {
	Target      string
	Family      winicmp.Family
	Count       uint32
	Size        int
	Timeout     time.Duration
	Interval    time.Duration
	TTL         int
	DF          bool
	Resolve     bool
	Source      string
	Unsupported []string
}

var ErrNoTarget = errors.New("no target")

type BadOptionError struct{ Arg string }

func (e *BadOptionError) Error() string { return fmt.Sprintf("Bad option %s.", e.Arg) }

type BadValueError struct {
	Option string
	Min    uint64
	Max    uint64
}

func (e *BadValueError) Error() string {
	return fmt.Sprintf("Bad value for option -%s, valid range is from %d to %d.", e.Option, e.Min, e.Max)
}

func Parse(args []string) (*Options, error) {
	opts := &Options{
		Count:    DefaultCount,
		Size:     DefaultSize,
		Timeout:  DefaultTimeout,
		Interval: DefaultInterval,
		TTL:      DefaultTTL,
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !isOption(arg) {
			if opts.Target != "" {
				return nil, &BadOptionError{Arg: arg}
			}
			opts.Target = arg
			continue
		}
		name, rest := splitOption(arg)
		take := func() (string, bool) {
			if rest != "" {
				return rest, true
			}
			if i+1 < len(args) {
				i++
				return args[i], true
			}
			return "", false
		}
		switch name {
		case "?":
			return nil, ErrHelp
		case "t":
			if rest != "" {
				return nil, &BadOptionError{Arg: arg}
			}
			opts.Count = 0
		case "a":
			if rest != "" {
				return nil, &BadOptionError{Arg: arg}
			}
			opts.Resolve = true
		case "f":
			if rest != "" {
				return nil, &BadOptionError{Arg: arg}
			}
			opts.DF = true
		case "p":
			if rest != "" {
				return nil, &BadOptionError{Arg: arg}
			}
			opts.Unsupported = append(opts.Unsupported, "-p")
		case "4":
			if rest != "" {
				return nil, &BadOptionError{Arg: arg}
			}
			opts.Family = winicmp.IPv4
		case "6":
			if rest != "" {
				return nil, &BadOptionError{Arg: arg}
			}
			opts.Family = winicmp.IPv6
		case "r":
			v, ok := take()
			if !ok {
				return nil, &BadOptionError{Arg: arg}
			}
			n, err := parseValue("r", v, 1, 9)
			if err != nil {
				return nil, err
			}
			_ = n
			opts.Unsupported = append(opts.Unsupported, "-r")
		case "s":
			v, ok := take()
			if !ok {
				return nil, &BadOptionError{Arg: arg}
			}
			n, err := parseValue("s", v, 1, 4)
			if err != nil {
				return nil, err
			}
			_ = n
			opts.Unsupported = append(opts.Unsupported, "-s")
		case "j", "k":
			v, ok := take()
			if !ok || v == "" {
				return nil, &BadOptionError{Arg: arg}
			}
			opts.Unsupported = append(opts.Unsupported, "-"+name)
		case "c":
			v, ok := take()
			if !ok {
				return nil, &BadOptionError{Arg: arg}
			}
			if _, err := parseValue("c", v, 0, 4294967295); err != nil {
				return nil, err
			}
			opts.Unsupported = append(opts.Unsupported, "-c")
		case "R":
			if rest != "" {
				return nil, &BadOptionError{Arg: arg}
			}
			opts.Unsupported = append(opts.Unsupported, "-R")
		case "v":
			v, ok := take()
			if !ok {
				return nil, &BadOptionError{Arg: arg}
			}
			if _, err := parseValue("v", v, 0, 255); err != nil {
				return nil, err
			}
		case "n":
			v, ok := take()
			if !ok {
				return nil, &BadOptionError{Arg: arg}
			}
			n, err := parseValue("n", v, 1, 4294967295)
			if err != nil {
				return nil, err
			}
			opts.Count = uint32(n)
		case "l":
			v, ok := take()
			if !ok {
				return nil, &BadOptionError{Arg: arg}
			}
			n, err := parseValue("l", v, 0, 65500)
			if err != nil {
				return nil, err
			}
			opts.Size = int(n)
		case "i":
			v, ok := take()
			if !ok {
				return nil, &BadOptionError{Arg: arg}
			}
			n, err := parseValue("i", v, 1, 255)
			if err != nil {
				return nil, err
			}
			opts.TTL = int(n)
		case "w":
			v, ok := take()
			if !ok {
				return nil, &BadOptionError{Arg: arg}
			}
			n, err := parseValue("w", v, 0, 4294967295)
			if err != nil {
				return nil, err
			}
			opts.Timeout = time.Duration(n) * time.Millisecond
		case "S":
			v, ok := take()
			if !ok || v == "" {
				return nil, &BadOptionError{Arg: arg}
			}
			opts.Source = v
		default:
			return nil, &BadOptionError{Arg: arg}
		}
	}
	if opts.Target == "" {
		return nil, ErrNoTarget
	}
	return opts, nil
}

var ErrHelp = errors.New("help")

func isOption(arg string) bool {
	return strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "/")
}

func splitOption(arg string) (string, string) {
	body := arg[1:]
	if body == "" {
		return "", ""
	}
	return body[:1], body[1:]
}

func parseValue(option, s string, min, max uint64) (uint64, error) {
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n < min || n > max {
		return 0, &BadValueError{Option: option, Min: min, Max: max}
	}
	return n, nil
}

// Run executes the ping loop and prints Windows-formatted output.
func Run(ctx context.Context, target *winicmp.Target, opts Options, out io.Writer, tr winicmp.Transport) int {
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = tr.Close()
		case <-done:
		}
	}()

	if target.Literal {
		fmt.Fprintf(out, "Pinging %s with %d bytes of data:\n", target.IP.String(), opts.Size)
	} else {
		fmt.Fprintf(out, "Pinging %s [%s] with %d bytes of data:\n", target.Input, target.IP.String(), opts.Size)
	}

	payload := make([]byte, opts.Size)
	for i := range payload {
		payload[i] = byte('a' + i%23)
	}

	id := os.Getpid() & 0xffff
	var (
		sent     uint32
		received uint32
		success  uint32
		sum      uint64
		minRTT   uint32 = ^uint32(0)
		maxRTT   uint32
	)

	for i := uint32(0); opts.Count == 0 || i < opts.Count; i++ {
		if ctx.Err() != nil {
			break
		}
		seq := int(i & 0xffff)
		start := time.Now()
		sent++
		if err := tr.Send(target.IP, id, seq, payload); err != nil {
			fmt.Fprintln(out, "PING: transmit failed. General failure.")
		} else {
			got := false
			deadline := start.Add(opts.Timeout)
			for {
				remaining := time.Until(deadline)
				if remaining <= 0 || ctx.Err() != nil {
					break
				}
				pkt, err := tr.Receive(remaining)
				if err != nil {
					break
				}
				if winicmp.IsEchoReply(pkt.Msg) {
					rid, rseq, ok := winicmp.EchoFields(pkt.Msg)
					if ok && rid == id && rseq == seq {
						rtt := time.Since(start)
						echo, _ := pkt.Msg.Body.(*icmp.Echo)
						size := 0
						if echo != nil {
							size = len(echo.Data)
						}
						label := replyLabel(pkt.Src, opts.Resolve)
						if target.Family == winicmp.IPv4 {
							fmt.Fprintf(out, "Reply from %s: bytes=%d time%s TTL=%d\n", label, size, wintext.PingRTT(rtt), wintext.LocalTTL(pkt.Src.IP, pkt.TTL))
						} else {
							fmt.Fprintf(out, "Reply from %s: time%s\n", label, wintext.PingRTT(rtt))
						}
						received++
						success++
						ms := uint32(rtt.Milliseconds())
						sum += uint64(ms)
						if ms < minRTT {
							minRTT = ms
						}
						if ms > maxRTT {
							maxRTT = ms
						}
						got = true
						break
					}
				}
				if winicmp.IsTimeExceeded(pkt.Msg) || winicmp.IsDstUnreach(pkt.Msg) {
					iid, iseq, _, _, ok := winicmp.InnerEcho(pkt.Msg, target.Family)
					if ok && iid == id && iseq == seq {
						label := replyLabel(pkt.Src, opts.Resolve)
						if winicmp.IsTimeExceeded(pkt.Msg) {
							fmt.Fprintf(out, "Reply from %s: TTL expired in transit.\n", label)
						} else {
							fmt.Fprintf(out, "Reply from %s: %s\n", label, winicmp.UnreachableText(target.Family, pkt.Msg.Code))
						}
						received++
						got = true
						break
					}
				}
			}
			if !got && ctx.Err() == nil {
				fmt.Fprintln(out, "Request timed out.")
			}
		}
		if opts.Interval > 0 {
			if wait := opts.Interval - time.Since(start); wait > 0 {
				select {
				case <-time.After(wait):
				case <-ctx.Done():
				}
			}
		}
	}

	if sent > 0 {
		fmt.Fprintln(out)
		fmt.Fprintf(out, "Ping statistics for %s:\n", target.IP.String())
		lost := sent - received
		percent := uint32(0)
		if sent > 0 {
			percent = lost * 100 / sent
		}
		fmt.Fprintf(out, "    Packets: Sent = %d, Received = %d, Lost = %d (%d%% loss),\n", sent, received, lost, percent)
		if success > 0 {
			avg := uint32(sum / uint64(success))
			if minRTT == ^uint32(0) {
				minRTT = 0
			}
			fmt.Fprintln(out, "Approximate round trip times in milli-seconds:")
			fmt.Fprintf(out, "    Minimum = %dms, Maximum = %dms, Average = %dms\n", minRTT, maxRTT, avg)
		}
	}
	if received == 0 {
		return 1
	}
	return 0
}

func replyLabel(addr *net.IPAddr, resolve bool) string {
	if !resolve {
		return addr.String()
	}
	if name := wintext.LookupName(addr.IP.String(), time.Second); name != "" {
		return fmt.Sprintf("%s [%s]", name, addr.String())
	}
	return addr.String()
}
