package wintext

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// TracertRTT returns the three-character RTT text used in tracert columns,
// without the surrounding padding. The caller right-aligns it in nine columns.
func TracertRTT(d time.Duration) string {
	if d < time.Millisecond {
		return "<1 ms"
	}
	return fmt.Sprintf("%d ms", d.Milliseconds())
}

// PingRTT returns the text after "time" in a Windows ping reply.
func PingRTT(d time.Duration) string {
	if d < time.Millisecond {
		return "<1ms"
	}
	return fmt.Sprintf("%dms", d.Milliseconds())
}

// TimeoutField is exactly nine columns and centres the asterisk the way
// Windows tracert does.
const TimeoutField = "     *   "

// HostLabel formats a hop address as Windows does when reverse DNS succeeds:
// "name [ip]", otherwise just "ip".
func HostLabel(addr *net.IPAddr, resolve bool) string {
	ip := addr.String()
	if !resolve {
		return ip
	}
	if name := LookupName(addr.IP.String(), time.Second); name != "" {
		return fmt.Sprintf("%s [%s]", name, ip)
	}
	return ip
}

// LookupName performs a bounded reverse lookup and returns the first PTR name
// without its trailing dot.
func LookupName(ip string, timeout time.Duration) string {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}
