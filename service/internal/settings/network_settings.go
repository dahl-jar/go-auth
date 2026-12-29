package settings

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

const (
	defaultPrefix   = "/auth"
	forwardedHeader = "X-Forwarded-For"
	defaultListen   = ":8080"
	defaultMetrics  = ":9464"
	httpPort        = ":80"
	httpsPort       = ":443"
	maxLabel        = 63
	maxHost         = 253
)

func allowed(value, extra string) bool {
	for _, letter := range value {
		if letter >= 'a' && letter <= 'z' || letter >= 'A' && letter <= 'Z' || letter >= '0' && letter <= '9' || strings.ContainsRune(extra, letter) {
			continue
		}
		return false
	}
	return true
}

func validHost(host string) bool {
	if address, err := netip.ParseAddr(host); err == nil {
		return address.Zone() == ""
	}
	if len(host) > maxHost {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > maxLabel || label[0] == '-' || label[len(label)-1] == '-' || !allowed(label, "-") {
			return false
		}
	}
	return true
}

func (reader *reader) address(name, fallback string) string {
	value := reader.value(name, fallback)
	if value == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil || host != "" && !validHost(host) || decimal(port, maxPort) == 0 {
		reader.problem(name + " must be a host and port or :port")
		return ""
	}
	return value
}

func validOrigin(value string) bool {
	if !strings.HasPrefix(value, "http://") && !strings.HasPrefix(value, "https://") {
		return false
	}
	origin, err := url.Parse(value)
	if err != nil || origin.User != nil || strings.ContainsAny(value, "?#") || origin.Path != "" {
		return false
	}
	return validOriginHost(origin)
}

func validOriginHost(origin *url.URL) bool {
	if !validHost(origin.Hostname()) || strings.HasPrefix(origin.Host, "[") != strings.Contains(origin.Hostname(), ":") {
		return false
	}
	return !strings.HasSuffix(origin.Host, ":") && (origin.Port() == "" || decimal(origin.Port(), maxPort) > 0)
}

func (reader *reader) origins() []string {
	value := reader.value("FRONTEND_ORIGINS", "")
	if value == "" {
		return nil
	}
	origins := strings.Split(value, ",")
	for i, origin := range origins {
		origins[i] = strings.TrimSpace(origin)
		if !validOrigin(origins[i]) {
			reader.problem("FRONTEND_ORIGINS must be a comma-separated list of HTTP or HTTPS origins")
			return nil
		}
		if !sentByBrowsers(origins[i]) {
			reader.problem("FRONTEND_ORIGINS must use lowercase hosts without a default port")
			return nil
		}
	}
	return origins
}

func sentByBrowsers(origin string) bool {
	if strings.HasPrefix(origin, "http://") && strings.HasSuffix(origin, httpPort) {
		return false
	}
	if strings.HasPrefix(origin, "https://") && strings.HasSuffix(origin, httpsPort) {
		return false
	}
	return origin == strings.ToLower(origin)
}

func (reader *reader) proxies() []netip.Prefix {
	value, _ := reader.lookup("TRUSTED_PROXIES")
	if strings.TrimSpace(value) == "" {
		return nil
	}
	var proxies []netip.Prefix
	for entry := range strings.SplitSeq(value, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(entry))
		if err != nil || prefix.Addr().Is4In6() {
			reader.problem("TRUSTED_PROXIES must be a comma-separated list of CIDR ranges")
			return nil
		}
		proxies = append(proxies, prefix.Masked())
	}
	return proxies
}

func (reader *reader) prefix() string {
	value := reader.value("ROUTE_PREFIX", defaultPrefix)
	if value == "" || value == "/" {
		return value
	}
	for segment := range strings.SplitSeq(strings.TrimPrefix(value, "/"), "/") {
		if value[0] != '/' || segment == "" || segment == "." || segment == ".." || !allowed(segment, "._~-") {
			reader.problem("ROUTE_PREFIX must be an absolute path without a trailing slash")
			return ""
		}
	}
	return value
}

func (reader *reader) header() string {
	value := reader.value("VISITOR_ADDRESS_HEADER", forwardedHeader)
	if !allowed(value, "!#$%&'*+-.^_\x60|~") {
		reader.problem("VISITOR_ADDRESS_HEADER must be an HTTP header name")
	}
	return http.CanonicalHeaderKey(value)
}
