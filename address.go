package main

import (
	"net"
	"net/netip"
	"strings"
)

var sharedIPv4 = netip.MustParsePrefix("100.64.0.0/10")

func localOnly(ip netip.Addr) bool {
	return ip.IsPrivate() || sharedIPv4.Contains(ip)
}

// Prefer a public IPv4. Within each class the outgoing route comes first.
func bestIPv4(candidates []netip.Addr) string {
	var fallback string
	for _, ip := range candidates {
		ip = ip.Unmap()
		if !ip.Is4() || !ip.IsGlobalUnicast() || ip.As4()[0] == 0 || ip.As4()[0] >= 240 {
			continue
		}
		if !localOnly(ip) {
			return ip.String()
		}
		if fallback == "" {
			fallback = ip.String()
		}
	}
	return fallback
}

func serverIPv4() string {
	var ips []netip.Addr
	// UDP connect asks the kernel for a source address. No packets are sent.
	conn, err := net.Dial("udp4", "192.0.2.1:53")
	if err == nil {
		ips = append(ips, conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr())
		conn.Close()
	}
	interfaces, _ := net.Interfaces()
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
				ips = append(ips, prefix.Addr())
			}
		}
	}
	return bestIPv4(ips)
}

func missingHost(s string) bool {
	return s == "" || strings.EqualFold(s, "change-me.invalid")
}

// Repair old defaults in memory only. A CDN origin IP is not a TLS name.
func (n *Node) clientDefaults() {
	if missingHost(n.Address) {
		n.Address = serverIPv4()
	}
	if n.Mode == cdn && missingHost(n.SNI) {
		n.SNI = ""
		if domain(n.Address) {
			n.SNI = n.Address
		}
	}
}
