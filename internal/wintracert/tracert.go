package wintracert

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

	"win_net/internal/winicmp"
	"win_net/internal/wintext"
)

const (
	DefaultMaxHops = 30
	DefaultTimeout = 4000 * time.Millisecond
	ProbeCount     = 3
	RequestSize    = 64
)

type Options struct {
	Target       string
	Family       winicmp.Family
	MaxHops      int
	Timeout      time.Duration
	ResolveNames bool
	Source       string
	Unsupported  []string
}

var ErrNoTarget = errors.New("no target")
var ErrHelp = errors.New("help")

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
		MaxHops:      DefaultMaxHops,
		Timeout:      DefaultTimeout,
		ResolveNames: true,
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
		case "d":
			if rest != "" {
				return nil, &BadOptionError{Arg: arg}
			}
			opts.ResolveNames = false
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
		case "h":
			v, ok := take()
			if !ok {
				return nil, &BadOptionError{Arg: arg}
			}
			n, err := parseValue("h", v, 1, 255)
			if err != nil {
				return nil, err
			}
			opts.MaxHops = int(n)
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
		case "j":
			v, ok := take()
			if !ok || v == "" {
				return nil, &BadOptionError{Arg: arg}
			}
			opts.Unsupported = append(opts.Unsupported, "-j")
		case "R":
			if rest != "" {
				return nil, &BadOptionError{Arg: arg}
			}
			opts.Unsupported = append(opts.Unsupported, "-R")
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

// Run executes the traceroute loop and prints Windows-formatted output.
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
		fmt.Fprintf(out, "Tracing route to %s over a maximum of %d hops\n\n", target.IP.String(), opts.MaxHops)
	} else {
		fmt.Fprintf(out, "Tracing route to %s [%s]\nover a maximum of %d hops:\n\n", target.Input, target.IP.String(), opts.MaxHops)
	}

	id := os.Getpid() & 0xffff
	payload := make([]byte, RequestSize)
	seq := 0
	reached := false

	for hop := 1; hop <= opts.MaxHops; hop++ {
		if ctx.Err() != nil {
			return 0
		}
		_ = tr.SetTTL(hop)
		var (
			rtts    [ProbeCount]string
			srcs    [ProbeCount]*net.IPAddr
			errText string
			errSrc  *net.IPAddr
		)
		for probe := 0; probe < ProbeCount; probe++ {
			rtts[probe] = wintext.TimeoutField
			if ctx.Err() != nil {
				return 0
			}
			start := time.Now()
			if err := tr.Send(target.IP, id, seq, payload); err != nil {
				seq++
				continue
			}
			current := seq
			seq++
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
					if ok && rid == id && rseq == current {
						rtts[probe] = wintext.TracertRTT(time.Since(start))
						srcs[probe] = pkt.Src
						if pkt.Src.IP.Equal(target.IP.IP) {
							reached = true
						}
						break
					}
				}
				if winicmp.IsTimeExceeded(pkt.Msg) || winicmp.IsDstUnreach(pkt.Msg) {
					iid, iseq, _, _, ok := winicmp.InnerEcho(pkt.Msg, target.Family)
					if ok && iid == id && iseq == current {
						if winicmp.IsTimeExceeded(pkt.Msg) {
							rtts[probe] = wintext.TracertRTT(time.Since(start))
							srcs[probe] = pkt.Src
						} else {
							errText = winicmp.UnreachableText(target.Family, pkt.Msg.Code)
							errSrc = pkt.Src
						}
						break
					}
				}
			}
		}

		if errText != "" && errSrc != nil {
			fmt.Fprintf(out, "%2d  %s  reports: %s\n", hop, errSrc.String(), errText)
			break
		}

		host := "Request timed out."
		for _, s := range srcs {
			if s != nil {
				host = wintext.HostLabel(s, opts.ResolveNames)
				break
			}
		}
		fmt.Fprintf(out, "%2d%9s%9s%9s  %s\n", hop, rtts[0], rtts[1], rtts[2], host)
		if reached {
			break
		}
	}

	fmt.Fprintln(out)
	fmt.Fprintln(out, "Trace complete.")
	return 0
}
