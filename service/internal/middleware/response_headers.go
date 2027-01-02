package middleware

import (
	"net/http"
	"slices"
	"strings"
)

const (
	allowedMethods = "GET, POST, PUT, DELETE, OPTIONS"
	allowedHeaders = "Authorization, Content-Type, X-Request-Id"
	exposedHeaders = "X-Request-Id, Retry-After"
	preflightAge   = "3600"
	requestMethod  = "Access-Control-Request-Method"
	requestHeaders = "Access-Control-Request-Headers"
)

func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		header := writer.Header()
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("X-Frame-Options", "DENY")
		header.Set("Strict-Transport-Security", "max-age=31536000 ; includeSubDomains")
		header.Set("Referrer-Policy", "no-referrer")
		header.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		header.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		header.Set("X-XSS-Protection", "0")
		next.ServeHTTP(writer, request)
	})
}

func CrossOrigin(origins []string) func(http.Handler) http.Handler {
	origins = slices.Clone(origins)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			header := writer.Header()
			header.Add("Vary", "Origin")
			origin := request.Header.Values("Origin")
			allowed := len(origin) == 1 && slices.Contains(origins, origin[0])
			preflight := request.Method == http.MethodOptions && len(request.Header.Values(requestMethod)) > 0
			if preflight {
				header.Add("Vary", requestMethod)
				header.Add("Vary", requestHeaders)
				if !allowed || !allowsPreflight(request.Header) {
					writer.WriteHeader(http.StatusForbidden)
					return
				}
			}
			if allowed {
				header.Set("Access-Control-Allow-Origin", origin[0])
				header.Set("Access-Control-Allow-Credentials", "true")
				if preflight {
					header.Set("Access-Control-Allow-Methods", allowedMethods)
					header.Set("Access-Control-Allow-Headers", allowedHeaders)
					header.Set("Access-Control-Max-Age", preflightAge)
					writer.WriteHeader(http.StatusNoContent)
					return
				}
				header.Set("Access-Control-Expose-Headers", exposedHeaders)
			}
			next.ServeHTTP(writer, request)
		})
	}
}

func allowsPreflight(header http.Header) bool {
	methods := header.Values(requestMethod)
	if len(methods) != 1 || !slices.Contains(strings.Split(allowedMethods, ", "), methods[0]) {
		return false
	}
	for _, line := range header.Values(requestHeaders) {
		for name := range strings.SplitSeq(line, ",") {
			if !allowedHeader(strings.Trim(name, " \t")) {
				return false
			}
		}
	}
	return true
}

func allowedHeader(name string) bool {
	for allowed := range strings.SplitSeq(allowedHeaders, ", ") {
		if strings.EqualFold(name, allowed) {
			return true
		}
	}
	return false
}
