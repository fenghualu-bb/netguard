// One authenticated guest on a single fixed exit. Only one active session. No credentials,
// real destinations, response bodies or endpoint details are written to the log.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"
)

var (
	hostname = regexp.MustCompile("^[a-z0-9-]+[.]trycloudflare[.]com$")
	// The authenticated guest uses the same HTTPS-only exit for GitHub
	// Actions control traffic. No direct routes or extra proxy listeners.
	actionsHost = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.]actions[.]githubusercontent[.]com$")
	label       = []byte(os.Getenv("GITHUB_RUN_ID") + "-" + os.Getenv("GITHUB_RUN_ATTEMPT"))
	side        = map[string]string{"linux": "exit", "darwin": "guest"}[runtime.GOOS]
)

func check(ok bool, message string) {
	if !ok {
		log.Fatal("FAIL ", message)
	}
}

func read(path string) []byte {
	b, err := os.ReadFile(path)
	check(err == nil && len(b) > 0, "missing guest material")
	return b
}

func write(path string, data []byte) {
	check(os.WriteFile(path+".tmp", data, 0600) == nil && os.Rename(path+".tmp", path) == nil, "guest file")
}

func initIdentity() {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	check(err == nil, "key generation")
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: side},
		DNSNames: []string{side + ".test"}, KeyUsage: x509.KeyUsageDigitalSignature,
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(26 * time.Minute),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	check(err == nil, "ephemeral certificate")
	write("private", x509.MarshalPKCS1PrivateKey(key))
	write("public.der", der)
}

func identity() (*tls.Config, *rsa.PrivateKey, *rsa.PublicKey) {
	key, err := x509.ParsePKCS1PrivateKey(read("private"))
	check(err == nil, "private key")
	peer, err := x509.ParseCertificate(read("peer/public.der"))
	check(err == nil, "peer certificate")
	other, ok := peer.PublicKey.(*rsa.PublicKey)
	check(ok && other.N.BitLen() == 3072, "peer key")
	pool := x509.NewCertPool()
	pool.AddCert(peer)
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{read("public.der")}, PrivateKey: key}},
		MinVersion: tls.VersionTLS13, RootCAs: pool, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, ServerName: "exit.test"}
	return cfg, key, other
}

func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(ip) && !netip.MustParsePrefix("198.18.0.0/15").Contains(ip)
}

func destination(line string, allowed map[string]bool) string {
	fields := strings.Fields(line)
	if len(fields) != 3 || fields[0] != "CONNECT" || (fields[2] != "HTTP/1.1" && fields[2] != "HTTP/1.0") {
		return ""
	}
	host, port, err := net.SplitHostPort(fields[1])
	host = strings.ToLower(host)
	control := os.Getenv("GUEST_MODE") == "continuity" && actionsHost.MatchString(host)
	if err != nil || port != "443" || !(allowed[host] || control) || net.ParseIP(host) != nil {
		return ""
	}
	return host
}

// Keep runner heartbeats and ordinary HTTPS out of the test fault. Peek at
// the local CONNECT prefix only, preserving every byte for the remote allowlist.
type bufferedConn struct {
	net.Conn
	reader       *bufio.Reader
	afterConnect func()
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

// The exit sends only the CONNECT response before the guest starts TLS.
// Hold the return pump after that write to model a silent TLS peer without
// triggering a local proxy CONNECT failure or looking at any TLS bytes.
func (c *bufferedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err == nil && n > 0 && c.afterConnect != nil {
		c.afterConnect()
		c.afterConnect = nil
	}
	return n, err
}

func delayClaude(conn net.Conn, delay time.Duration, afterConnect func()) net.Conn {
	const prefix = "CONNECT claude.ai:443 "
	c := &bufferedConn{Conn: conn, reader: bufio.NewReader(conn)}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	head, err := c.reader.Peek(len(prefix))
	c.SetReadDeadline(time.Time{})
	if err == nil && strings.EqualFold(string(head), prefix) {
		if os.Getenv("GUEST_MODE") == "continuity" {
			// Guest-only negative control. Record an attempt before forwarding
			// any bytes, even if CONNECT is subsequently rejected.
			_ = os.Rename("watch-connect", "connect-seen")
		}
		// Let the local proxy finish CONNECT. Stalling before its
		// acknowledgement can cause a proxy reset instead of a TLS stall.
		c.afterConnect = func() {
			// One-shot VM timing barrier. No metadata or bytes are saved.
			if delay > 0 && os.Getenv("GUEST_MODE") == "continuity" {
				_ = os.Rename("await-stall", "stall-entered")
			}
			time.Sleep(delay)
			afterConnect()
		}
	}
	return c
}

func pipe(a, b net.Conn) {
	defer a.Close()
	defer b.Close()
	deadline := time.Now().Add(150 * time.Second)
	a.SetDeadline(deadline)
	b.SetDeadline(deadline)
	done := make(chan struct{}, 2)
	pump := func(dst, src net.Conn) { io.Copy(dst, io.LimitReader(src, 32<<20)); done <- struct{}{} }
	go pump(a, b)
	go pump(b, a)
	<-done
}

// Only named HTTPS tests. Never resolve a caller-supplied arbitrary hostname.
func forward(stream net.Conn, allowed map[string]bool) {
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReaderSize(stream, 8192)
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return
	}
	host := destination(string(line), allowed)
	if host == "" {
		io.WriteString(stream, "HTTP/1.1 403 Forbidden\r\n\r\n")
		return
	}
	for i := 0; ; i++ {
		data, err := reader.ReadSlice('\n')
		if err != nil || i > 24 {
			return
		}
		if string(data) == "\r\n" {
			break
		}
	}
	if reader.Buffered() != 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return
	}
	for _, ip := range ips {
		if !public(ip) {
			continue
		}
		out, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), "443"))
		if err != nil {
			continue
		}
		io.WriteString(stream, "HTTP/1.1 200 Connection established\r\n\r\n")
		pipe(stream, out)
		return
	}
	io.WriteString(stream, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
}

func muxConfig() *yamux.Config {
	c := yamux.DefaultConfig()
	c.LogOutput = io.Discard
	c.KeepAliveInterval = 7 * time.Second
	c.ConnectionWriteTimeout = 12 * time.Second
	c.MaxStreamWindowSize = 1024 * 1024
	return c
}

// A temporary tunnel can reset even when both VMs are still alive. Permit
// only the same authenticated guest to reconnect, serially, within a short
// window. Never increase the total stream budget or the VM lifetime.
const maxSessions = 3
const maxStreams = 1600

type allocation struct {
	active   atomic.Bool
	sessions atomic.Int32
	streams  atomic.Int32
}

func (a *allocation) enter() bool {
	if !a.active.CompareAndSwap(false, true) {
		return false
	}
	if a.sessions.Add(1) > maxSessions || a.streams.Load() >= maxStreams {
		a.active.Store(false)
		return false
	}
	return true
}

func allowedHosts() map[string]bool {
	allowed := map[string]bool{}
	for _, s := range strings.Fields(string(read("hosts"))) {
		allowed[s] = true
	}
	return allowed
}

// Only after the remote exit has independently refused the negative control,
// reject unrelated runner traffic at ingress too. It must not exhaust the
// authenticated channel or cause a fallback to a different proxy.
func permittedRequest(c net.Conn, allowed map[string]bool) net.Conn {
	reader := bufio.NewReaderSize(c, 8192)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	defer c.SetReadDeadline(time.Time{})
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return nil
	}
	if destination(string(line), allowed) == "" {
		c.SetWriteDeadline(time.Now().Add(time.Second))
		io.WriteString(c, "HTTP/1.1 403 Forbidden\r\n\r\n")
		return nil
	}
	// Put back just the validated line. Forward all following bytes unchanged.
	return &bufferedConn{Conn: c, reader: bufio.NewReader(io.MultiReader(strings.NewReader(string(line)), reader))}
}

func serve() {
	cfg, _, _ := identity()
	allowed := allowedHosts()
	var guest allocation
	done := make(chan struct{}, maxSessions)
	slots := make(chan struct{}, 64)
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" && r.Method == http.MethodGet {
			w.Header().Set("Cache-Control", "no-store")
			fmt.Fprintf(w, "%x", sha256.Sum256(cfg.Certificates[0].Certificate[0]))
			return
		}
		if r.URL.Path != "/ci" || guest.active.Load() {
			http.NotFound(w, r)
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		conn := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
		ws.SetReadLimit(2 << 20)
		secure := tls.Server(conn, cfg)
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		if secure.HandshakeContext(ctx) != nil || !guest.enter() {
			return
		}
		defer func() {
			guest.active.Store(false)
			done <- struct{}{}
		}()
		session, err := yamux.Server(secure, muxConfig())
		if err != nil {
			return
		}
		defer session.Close()
		fmt.Println("PASS one authenticated guest connected")
		for guest.streams.Load() < maxStreams {
			stream, err := session.Accept()
			if err != nil {
				fmt.Println("OBS accepted streams", guest.streams.Load())
				return
			}
			guest.streams.Add(1)
			select {
			case slots <- struct{}{}:
				go func() { defer func() { <-slots }(); forward(stream, allowed) }()
			default:
				stream.Close()
			}
		}
		fmt.Println("OBS stream budget exhausted")
	}
	server := &http.Server{Addr: "127.0.0.1:18941", Handler: http.HandlerFunc(handler),
		ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { server.ListenAndServe() }()
	deadline := time.After(23 * time.Minute)
	var grace <-chan time.Time
	for {
		select {
		case <-done:
			grace = time.After(20 * time.Second)
		case <-grace:
			if !guest.active.Load() {
				fmt.Println("PASS authenticated session ended")
				return
			}
			grace = nil
		case <-deadline:
			log.Fatal("FAIL peer timed out")
		}
	}
}

func lookup(ctx context.Context, endpoint, host string) string {
	// Only the guest transport is resolved here. No user data or credentials.
	req, err := http.NewRequestWithContext(ctx, "GET", endpoint+"?type=A&name="+host, nil)
	check(err == nil, "DNS request")
	req.Header.Set("Accept", "application/dns-json")
	res, err := (&http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		fmt.Println("OBS DNS unavailable")
		return ""
	}
	defer res.Body.Close()
	var data struct {
		Status int
		Answer []struct {
			Type int
			Data string
		}
	}
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 32768)).Decode(&data) != nil {
		fmt.Println("OBS DNS response", res.StatusCode)
		return ""
	}
	fmt.Println("OBS DNS status", data.Status, "answers", len(data.Answer))
	if data.Status == 0 {
		for _, record := range data.Answer {
			ip, err := netip.ParseAddr(record.Data)
			if record.Type == 1 && err == nil && ip.Is4() && public(ip) {
				return ip.String()
			}
		}
	}
	return ""
}

func peerClient(host, addr string) *http.Client {
	// Only the VM transport uses this address. TLS authenticates the full
	// allocated hostname, with no redirect or alternative Host header.
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != host+":443" {
				return nil, fmt.Errorf("unexpected transport destination")
			}
			return (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, "tcp4", net.JoinHostPort(addr, "443"))
		},
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func ready(ctx context.Context, host, addr string) bool {
	client := peerClient(host, addr)
	defer client.CloseIdleConnections()
	client.Timeout = 5 * time.Second
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/health", nil)
	if err != nil {
		return false
	}
	res, err := client.Do(req)
	if err != nil {
		fmt.Println("OBS transport health unavailable")
		return false
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 65))
	fmt.Println("OBS transport health status", res.StatusCode)
	return err == nil && res.StatusCode == 200 && string(body) == fmt.Sprintf("%x", sha256.Sum256(read("public.der")))
}

func peerAddress(host string) string {
	// Keep the same registered name. New DNS records may take several
	// minutes to appear. This wait precedes all protection checks.
	ctx, cancel := context.WithTimeout(context.Background(), 17*time.Minute)
	defer cancel()
	started := time.Now()
	for ctx.Err() == nil {
		ips, _ := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		if len(ips) == 0 {
			for _, endpoint := range []string{"https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"} {
				if ip := lookup(ctx, endpoint, host); ip != "" {
					ips = append(ips, netip.MustParseAddr(ip))
					break
				}
			}
		}
		for _, ip := range ips {
			if public(ip) && ready(ctx, host, ip.String()) {
				fmt.Println("PASS authenticated guest transport health after", time.Since(started).Round(time.Second))
				return ip.String()
			}
		}
		time.Sleep(12 * time.Second)
	}
	log.Fatal("FAIL temporary transport not ready")
	return ""
}

type streamOpener interface{ Open() (net.Conn, error) }

type transportRoute struct {
	mu      sync.Mutex
	current streamOpener
	ready   chan struct{}
}

func newRoute(session streamOpener) *transportRoute {
	r := &transportRoute{ready: make(chan struct{})}
	r.publish(session)
	return r
}

func (r *transportRoute) disconnect() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.current = nil
	r.ready = make(chan struct{})
}

func (r *transportRoute) publish(session streamOpener) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.current = session
	close(r.ready)
}

func (r *transportRoute) open(timeout time.Duration) (net.Conn, error) {
	r.mu.Lock()
	ready := r.ready
	r.mu.Unlock()
	select {
	case <-ready:
		r.mu.Lock()
		s := r.current
		r.mu.Unlock()
		if s != nil {
			return s.Open()
		}
	case <-time.After(timeout):
	}
	return nil, fmt.Errorf("no authenticated test channel")
}

func connect() {
	allowed := allowedHosts()
	cfg, key, _ := identity()
	plain, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, key, read("peer/route.bin"), label)
	host, addr, found := strings.Cut(string(plain), "|")
	ip, parseErr := netip.ParseAddr(addr)
	check(err == nil && found && hostname.MatchString(host) && parseErr == nil && ip.Is4() && public(ip), "rendezvous")
	dial := func(budget time.Duration) *yamux.Session {
		client := peerClient(host, addr)
		ctx, cancel := context.WithTimeout(context.Background(), budget)
		defer cancel()
		var ws *websocket.Conn
		last := ""
		for ctx.Err() == nil {
			var response *http.Response
			ws, response, err = websocket.Dial(ctx, "wss://"+host+"/ci", &websocket.DialOptions{HTTPClient: client})
			if err == nil {
				break
			}
			kind := "socket"
			if response != nil {
				kind = fmt.Sprintf("HTTP %d", response.StatusCode)
				response.Body.Close()
			} else {
				for _, hint := range []string{"lookup", "timeout", "certificate", "deadline", "refused", "EOF", "reset"} {
					if strings.Contains(err.Error(), hint) {
						kind = hint
						break
					}
				}
			}
			if kind != last {
				fmt.Println("OBS transport", kind)
				last = kind
			}
			time.Sleep(800 * time.Millisecond)
		}
		check(ws != nil && err == nil, "test transport unavailable")

		raw := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
		ws.SetReadLimit(2 << 20)
		secure := tls.Client(raw, cfg)
		check(secure.HandshakeContext(ctx) == nil, "exit identity")
		session, err := yamux.Client(secure, muxConfig())
		check(err == nil, "test session")

		_, err = session.Ping()
		check(err == nil, "peer confirmation")

		return session
	}
	session := dial(55 * time.Second)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err == nil, "local listener")
	defer listener.Close()
	// Persist only a VM-private ephemeral port and the transport peer for route exclusion.
	addrs := []string{addr + "/32"}
	data, err := json.Marshal(map[string]any{"port": listener.Addr().(*net.TCPAddr).Port, "transport": addrs})
	check(err == nil && len(addrs) > 0, "route info")
	write("ready", data)
	// Restore the control transport only. Drop interrupted streams. New
	// sockets may wait for reauthentication but cannot use any other route.
	route := newRoute(session)
	go func() {
		for n := 1; n < maxSessions; n++ {
			<-session.CloseChan()
			route.disconnect()
			fmt.Println("OBS authenticated transport interrupted")
			session = dial(14 * time.Second)
			route.publish(session)
			fmt.Println("OBS authenticated transport restored")
		}
		<-session.CloseChan()
		listener.Close()
	}()
	// Simulate failure beyond a healthy local listener. Drop existing and new
	// streams, keeping the authenticated control connection open for recovery.
	var clients sync.Map
	go func() {
		for {
			if _, err := os.Stat("outage"); err == nil {
				clients.Range(func(conn, _ any) bool { conn.(net.Conn).Close(); return true })
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	for {
		c, err := listener.Accept()
		check(err == nil, "test channel closed")
		go func() {
			clients.Store(c, true)
			defer clients.Delete(c)
			if _, err := os.Stat("outage"); !os.IsNotExist(err) {
				c.Close()
				return
			}
			// Guest-only timing control. Delay new connections without
			// inspecting TLS or changing the destination allow list.
			// Select the delay once per connection. Removing the marker
			// restores new connections without rescuing a stalled stream.
			var delay time.Duration
			if _, err := os.Stat("stall"); err == nil {
				delay = 4200 * time.Millisecond
			} else if _, err := os.Stat("jitter"); err == nil {
				delay = 2050 * time.Millisecond
			}
			var peer net.Conn = c
			if _, err := os.Stat("filter-local"); err == nil {
				peer = permittedRequest(c, allowed)
				if peer == nil {
					c.Close()
					return
				}
			}
			_, watchErr := os.Stat("watch-connect")
			if delay > 0 || watchErr == nil {
				peer = delayClaude(peer, delay, func() {
					// A full sample may start before the first quick round.
					// Only extend the fault after the guest observes revocation.
					if _, err := os.Stat("hold-review"); err == nil {
						time.Sleep(9 * time.Second)
					}
				})
				if _, err := os.Stat("outage"); !os.IsNotExist(err) {
					c.Close()
					return
				}
			}
			if _, err := os.Stat("outage"); !os.IsNotExist(err) {
				c.Close()
				return
			}
			stream, err := route.open(4 * time.Second)
			if err != nil {
				c.Close()
				return
			}
			pipe(peer, stream)
		}()
	}
}

func main() {
	log.SetFlags(0)
	check(os.Getenv("GITHUB_ACTIONS") == "true" && os.Getenv("GUEST_HOSTING") == "github-hosted" &&
		os.Getenv("GITHUB_REF") == "refs/heads/test/macos-pf-ne-20261217" && os.Getenv("GITHUB_RUN_ID") != "" &&
		os.Geteuid() != 0 && len(os.Args) == 2 && side != "", "requires a disposable hosted test runner")
	switch os.Args[1] {
	case "init":
		initIdentity()
	case "seal":
		check(side == "exit", "server only")
		_, _, other := identity()
		host := strings.TrimSpace(string(read("route")))
		check(hostname.MatchString(host), "tunnel host")
		encrypted, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, other, []byte(host+"|"+peerAddress(host)), label)
		check(err == nil, "seal")
		write("route.bin", encrypted)
	case "exit":
		check(side == "exit", "server only")
		serve()
	case "guest":
		check(side == "guest", "client only")
		connect()
	default:
		check(false, "unknown command")
	}
}
