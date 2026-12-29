package middleware

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

const forwardedHeader = "X-Forwarded-For"

func VisitorAddress(trusted []netip.Prefix, header string) func(http.Handler) http.Handler {
	trusted = slices.Clone(trusted)
	return func(next http.Handler) http.Handler {
		if strings.EqualFold(header, forwardedHeader) {
			return next
		}
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			remote := request.RemoteAddr
			if trustedPeer(remote, trusted) {
				if visitor, valid := visitorIP(request.Header.Values(header)); valid {
					request.RemoteAddr = visitor.String()
					defer func() { request.RemoteAddr = remote }()
				}
			}
			next.ServeHTTP(writer, request)
		})
	}
}

func trustedPeer(remote string, trusted []netip.Prefix) bool {
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	peer, err := netip.ParseAddr(remote)
	if err != nil {
		return false
	}
	peer = peer.WithZone("").Unmap()
	return slices.ContainsFunc(trusted, func(prefix netip.Prefix) bool { return prefix.Contains(peer) })
}

func visitorIP(values []string) (netip.Addr, bool) {
	if len(values) != 1 {
		return netip.Addr{}, false
	}
	visitor, err := netip.ParseAddr(strings.Trim(values[0], " \t"))
	if err != nil || visitor.Zone() != "" {
		return netip.Addr{}, false
	}
	return visitor.Unmap(), true
}
