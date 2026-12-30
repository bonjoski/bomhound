package safehttp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"

	kitsafehttp "github.com/bonjoski/kit/safehttp"
)

var (
	// ErrBlockedIP is returned when an address resolves to a restricted/private/loopback IP.
	ErrBlockedIP = errors.New("access to blocked IP address denied")
	// ErrTooManyRedirects is returned when the redirect hop cap is exceeded.
	ErrTooManyRedirects = errors.New("stopped after exceeding redirect limit")
	// ErrInsecureRedirectScheme is returned when redirecting to a non-HTTPS scheme.
	ErrInsecureRedirectScheme = errors.New("redirect to non-HTTPS scheme prohibited")
)

// lookupIP can be overridden in tests.
var lookupIP = func(ctx context.Context, network, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, network, host)
}

// IsBlockedAddr delegates to github.com/bonjoski/kit/safehttp.IsBlockedAddr.
func IsBlockedAddr(addr netip.Addr) bool {
	return kitsafehttp.IsBlockedAddr(addr)
}

// IsBlockedIP delegates to github.com/bonjoski/kit/safehttp.IsBlockedIP.
func IsBlockedIP(ip net.IP) bool {
	return kitsafehttp.IsBlockedIP(ip)
}

func parseHostAddr(host string) (netip.Addr, bool) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr, true
	}
	if ip := net.ParseIP(host); ip != nil {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			return addr, true
		}
	}
	return netip.Addr{}, false
}

// SafeControl delegates socket destination validation to github.com/bonjoski/kit/safehttp.SafeControl.
func SafeControl(network, address string, c syscall.RawConn) error {
	if err := kitsafehttp.SafeControl(network, address, c); err != nil {
		if errors.Is(err, kitsafehttp.ErrBlockedIP) {
			return fmt.Errorf("%w: %w", ErrBlockedIP, err)
		}
		return err
	}
	return nil
}

// NewSafeDialer creates a net.Dialer configured with SafeControl and standard timeouts.
func NewSafeDialer(timeout time.Duration) *net.Dialer {
	dialTimeout := timeout
	if dialTimeout <= 0 {
		dialTimeout = 30 * time.Second
	}
	return &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
		Control:   SafeControl,
	}
}

// SafeDialContext resolves the host, verifies that all resolved IP addresses are safe,
// and dials using a safe net.Dialer.
func SafeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := NewSafeDialer(30 * time.Second)
	return SafeDialContextWithDialer(ctx, network, addr, dialer)
}

// SafeDialContextWithDialer performs pre-dial IP verification and then invokes dialer.DialContext.
func SafeDialContextWithDialer(ctx context.Context, network, addr string, dialer *net.Dialer) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid address %q: %w", addr, err)
	}

	if parsedAddr, ok := parseHostAddr(host); ok {
		if IsBlockedAddr(parsedAddr) {
			return nil, fmt.Errorf("%w: %s", ErrBlockedIP, parsedAddr.Unmap())
		}
	} else {
		ips, err := lookupIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve host %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for host %q", host)
		}
		for _, ip := range ips {
			if IsBlockedIP(ip) {
				return nil, fmt.Errorf("%w: host %q resolved to blocked IP %s", ErrBlockedIP, host, ip)
			}
		}
	}

	return dialer.DialContext(ctx, network, addr)
}

// CheckRedirect enforces:
// 1. Up to 3 redirects maximum (stops when len(via) >= 3)
// 2. Prohibits redirecting to non-HTTPS schemes
// 3. Validates redirect destination IPs against the safe IP filter
// 4. Strips Authorization header on cross-origin redirects
func CheckRedirect(req *http.Request, via []*http.Request) error {
	return checkRedirectWithMax(req, via, 3)
}

func checkRedirectWithMax(req *http.Request, via []*http.Request, maxHops int) error {
	if maxHops < 0 {
		maxHops = 0
	}
	if maxHops > 10 {
		maxHops = 10
	}
	if len(via) >= maxHops {
		if maxHops == 3 {
			return ErrTooManyRedirects
		}
		return fmt.Errorf("%w (%d)", ErrTooManyRedirects, maxHops)
	}

	if req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
		scheme := ""
		if req.URL != nil {
			scheme = req.URL.Scheme
		}
		return fmt.Errorf("%w: scheme %q", ErrInsecureRedirectScheme, scheme)
	}

	host := req.URL.Hostname()
	if host == "" {
		return errors.New("redirect URL has empty host")
	}

	if len(via) > 0 && via[0].URL != nil && !strings.EqualFold(host, via[0].URL.Hostname()) {
		req.Header.Del("Authorization")
	}

	if parsedAddr, ok := parseHostAddr(host); ok {
		if IsBlockedAddr(parsedAddr) {
			return fmt.Errorf("%w: %s", ErrBlockedIP, parsedAddr.Unmap())
		}
	} else {
		ctx := req.Context()
		ips, err := lookupIP(ctx, "ip", host)
		if err != nil {
			return fmt.Errorf("failed to resolve redirect host %q: %w", host, err)
		}
		if len(ips) == 0 {
			return fmt.Errorf("no IP addresses resolved for redirect host %q", host)
		}
		for _, ip := range ips {
			if IsBlockedIP(ip) {
				return fmt.Errorf("%w: redirect host %q resolved to blocked IP %s", ErrBlockedIP, host, ip)
			}
		}
	}

	return nil
}

// NewClient returns an *http.Client configured with SSRF protection,
// safe dialer/transport, and secure redirect handling.
func NewClient(timeout time.Duration) *http.Client {
	return NewSafeHTTPClient(timeout)
}

// NewSafeHTTPClient returns an *http.Client configured with SSRF protection,
// safe dialer/transport, and secure redirect handling.
func NewSafeHTTPClient(timeout time.Duration) *http.Client {
	return NewSafeHTTPClientWithMaxRedirects(timeout, 3)
}

// NewSafeHTTPClientWithMaxRedirects returns an *http.Client enforcing maxHops (0..10) redirects.
func NewSafeHTTPClientWithMaxRedirects(timeout time.Duration, maxHops int) *http.Client {
	dialer := NewSafeDialer(timeout)

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return SafeDialContextWithDialer(ctx, network, addr, dialer)
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return checkRedirectWithMax(req, via, maxHops)
		},
	}
}
