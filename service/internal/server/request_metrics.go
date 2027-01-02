package server

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const (
	mailFailures    = "go_auth_mail_publish_failures_total"
	requestCount    = "go_auth_http_requests_total"
	requestDuration = "go_auth_http_request_duration_seconds"
)

func metrics() (http.Handler, func(string, string, int, time.Duration), func()) {
	durationBuckets := []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 20, 30}
	labels := []string{"route", "method", "status"}
	requests := prometheus.NewCounterVec(prometheus.CounterOpts{Name: requestCount, Help: "Number of HTTP requests."}, labels)
	durations := prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: requestDuration, Help: "HTTP request duration in seconds.", Buckets: durationBuckets}, labels)
	failures := prometheus.NewCounter(prometheus.CounterOpts{Name: mailFailures, Help: "Failed mail publication attempts."})
	registry := prometheus.NewRegistry()
	registry.MustRegister(requests, durations, failures)
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
	return mux, func(route, method string, status int, duration time.Duration) {
		code := strconv.Itoa(status)
		requests.WithLabelValues(route, method, code).Inc()
		durations.WithLabelValues(route, method, code).Observe(duration.Seconds())
	}, failures.Inc
}
