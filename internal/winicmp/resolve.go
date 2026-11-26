package winicmp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

var ErrNotFound = errors.New("name not found")

// Target is a resolved command-line target.
type Target struct {
	Input   string
	IP      *net.IPAddr
	Family  Family
	Literal bool
}

// ResolveTarget resolves a hostname or IP literal, honouring a forced family.
// family 0 means "use the system resolver order", matching Windows' use of
// GetAddrInfoW with AF_UNSPEC.
func ResolveTarget(input string, family Family) (*Target, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, ErrNotFound
	}

	if ip, zone, ok := literalIP(input); ok {
		fam := IPv4
		if ip.To4() == nil {
			fam = IPv6
		}
		if family != 0 && family != fam {
			return nil, fmt.Errorf("%s is not an IPv%d address", input, family)
		}
		return &Target{Input: input, IP: &net.IPAddr{IP: ip, Zone: zone}, Family: fam, Literal: true}, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var ips []net.IPAddr
	var err error
	switch family {
	case IPv4:
		var v4 []net.IP
		v4, err = net.DefaultResolver.LookupIP(ctx, "ip4", input)
		for _, ip := range v4 {
			ips = append(ips, net.IPAddr{IP: ip})
		}
	case IPv6:
		var v6 []net.IP
		v6, err = net.DefaultResolver.LookupIP(ctx, "ip6", input)
		for _, ip := range v6 {
			ips = append(ips, net.IPAddr{IP: ip})
		}
	default:
		ips, err = net.DefaultResolver.LookupIPAddr(ctx, input)
	}
	if err != nil || len(ips) == 0 {
		return nil, ErrNotFound
	}

	chosen := ips[0]
	fam := IPv4
	if chosen.IP.To4() == nil {
		fam = IPv6
	}
	return &Target{Input: input, IP: &chosen, Family: fam, Literal: false}, nil
}

func literalIP(input string) (net.IP, string, bool) {
	if ip := net.ParseIP(input); ip != nil {
		return ip, "", true
	}
	if strings.Contains(input, "%") {
		if addr, err := net.ResolveIPAddr("ip", input); err == nil {
			return addr.IP, addr.Zone, true
		}
	}
	return nil, "", false
}

// ResolveSource resolves a -S argument.
func ResolveSource(input string, family Family) (*net.IPAddr, error) {
	t, err := ResolveTarget(input, family)
	if err != nil {
		return nil, err
	}
	return t.IP, nil
}
