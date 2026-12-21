package ratelimit

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

const (
	forwardedHeader        = "X-Forwarded-For"
	unknownAddress         = "unknown"
	proxyFallbackReason    = "no_forwarded_address"
	peerParseFailureReason = "unreadable_peer"
	ipv6PrefixBits         = 64
)

func clientAddress(request *http.Request, trustedProxies []netip.Prefix) (address string, fallback string) {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err != nil {
		host = request.RemoteAddr
	}

	peer, err := netip.ParseAddr(host)
	if err != nil {
		return unknownAddress, peerParseFailureReason
	}

	peer = peer.Unmap().WithZone("")
	selected := peer
	if trustedProxy(peer, trustedProxies) {
		selected = forwardedAddress(request.Header, peer, trustedProxies)
		if selected == peer {
			fallback = proxyFallbackReason
		}
	}

	if selected.Is4() {
		return selected.String(), fallback
	}

	return netip.PrefixFrom(selected, ipv6PrefixBits).Masked().String(), fallback
}

func trustedProxy(address netip.Addr, trustedProxies []netip.Prefix) bool {
	for _, prefix := range trustedProxies {
		if prefix.Contains(address) {
			return true
		}
	}

	return false
}

func forwardedAddress(header http.Header, peer netip.Addr, trustedProxies []netip.Prefix) netip.Addr {
	for _, line := range slices.Backward(header.Values(forwardedHeader)) {
		for {
			separator := strings.LastIndexByte(line, ',')
			entry := strings.TrimSpace(line[separator+1:])
			candidate, err := netip.ParseAddr(entry)
			if err != nil {
				return peer
			}

			candidate = candidate.Unmap().WithZone("")
			if !trustedProxy(candidate, trustedProxies) {
				return candidate
			}

			if separator < 0 {
				break
			}
			line = line[:separator]
		}
	}

	return peer
}
