package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"win_net/internal/winicmp"
	"win_net/internal/winping"
	"win_net/internal/wintext"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	opts, err := winping.Parse(args)
	if err != nil {
		switch {
		case errors.Is(err, winping.ErrHelp):
			fmt.Print(wintext.PingUsage)
			return 0
		case errors.Is(err, winping.ErrNoTarget):
			fmt.Print(wintext.PingUsage)
			return 1
		default:
			fmt.Println(err)
			fmt.Println()
			fmt.Print(wintext.PingUsage)
			return 1
		}
	}

	for _, opt := range opts.Unsupported {
		fmt.Fprintf(os.Stderr, "win-ping: %s is accepted for Windows compatibility but is not implemented on Linux; the packet is unchanged.\n", opt)
	}

	target, err := winicmp.ResolveTarget(opts.Target, opts.Family)
	if err != nil {
		fmt.Printf("Ping request could not find host %s. Please check the name and try again.\n", opts.Target)
		return 1
	}

	var src *net.IPAddr
	if opts.Source != "" {
		src, err = winicmp.ResolveSource(opts.Source, target.Family)
		if err != nil {
			fmt.Fprintf(os.Stderr, "win-ping: invalid source address %q\n", opts.Source)
			return 1
		}
	}

	tr, err := winicmp.Open(target.Family, src, opts.TTL)
	if err != nil {
		printSocketError(err)
		return 1
	}
	defer tr.Close()

	if opts.DF {
		if target.Family == winicmp.IPv6 {
			fmt.Fprintln(os.Stderr, "win-ping: -f is IPv4-only; ignored.")
		} else if err := tr.SetDF(); err != nil {
			fmt.Fprintf(os.Stderr, "win-ping: could not set Don't Fragment: %v\n", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return winping.Run(ctx, target, *opts, os.Stdout, tr)
}

func printSocketError(err error) {
	fmt.Fprintf(os.Stderr, "win-ping: %v\n", err)
	msg := strings.ToLower(err.Error())
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) ||
		strings.Contains(msg, "operation not permitted") || strings.Contains(msg, "permission denied") {
		exe, _ := os.Executable()
		exe, _ = filepath.Abs(exe)
		fmt.Fprintf(os.Stderr, "win-ping: raw ICMP needs CAP_NET_RAW. Run:\n  sudo setcap cap_net_raw+ep %s\n", exe)
	}
}
