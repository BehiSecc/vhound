package scan

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BehiSecc/vhound/internal/target"
)

// vhostServer serves a distinct page only for dev.corp.test.
func vhostServer(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hostOnly(r) == "dev.corp.test" {
			fmt.Fprint(w, "<title>Dev</title> dev site")
			return
		}
		fmt.Fprint(w, "<title>Default</title> nothing here")
	}))
	t.Cleanup(srv.Close)
	return srv
}

// listen runs handle for every connection on a local listener.
func listen(t *testing.T, handle func(net.Conn)) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go handle(c)
		}
	}()
	return l.Addr().String()
}

func pipe(a, b net.Conn) {
	go func() { io.Copy(a, b); a.Close() }()
	io.Copy(b, a)
	b.Close()
}

func TestScanThroughHTTPProxy(t *testing.T) {
	srv := vhostServer(t)
	var mu sync.Mutex
	var connects []string
	proxyAddr := listen(t, func(c net.Conn) {
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil || req.Method != http.MethodConnect {
			c.Close()
			return
		}
		mu.Lock()
		connects = append(connects, req.Host)
		mu.Unlock()
		up, err := net.Dial("tcp", req.Host)
		if err != nil {
			io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			c.Close()
			return
		}
		io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		pipe(c, up)
	})

	tg := serverTarget(t, srv.URL)
	c := run(t, Config{Words: []string{"dev", "www"}, Domains: []string{"corp.test"},
		Options: Options{Proxy: &url.URL{Scheme: "http", Host: proxyAddr}}}, tg)
	if got := c.hosts(); !slices.Equal(got, []string{"dev.corp.test"}) {
		t.Fatalf("hits %v (errors %v)", got, c.errs)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(connects) == 0 || connects[0] != tg.Addr() {
		t.Errorf("proxy CONNECTs %v, want target %s", connects, tg.Addr())
	}
}

func TestScanThroughSOCKS5Proxy(t *testing.T) {
	srv := vhostServer(t)
	proxyAddr := listen(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		hdr := make([]byte, 2)
		if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 5 {
			c.Close()
			return
		}
		io.ReadFull(br, make([]byte, hdr[1])) // auth methods
		c.Write([]byte{5, 0})                 // no auth
		req := make([]byte, 4)
		if _, err := io.ReadFull(br, req); err != nil || req[1] != 1 {
			c.Close()
			return
		}
		var host string
		switch req[3] {
		case 1:
			ip := make([]byte, 4)
			io.ReadFull(br, ip)
			host = net.IP(ip).String()
		case 3:
			n, _ := br.ReadByte()
			name := make([]byte, n)
			io.ReadFull(br, name)
			host = string(name)
		default:
			c.Close()
			return
		}
		pb := make([]byte, 2)
		io.ReadFull(br, pb)
		up, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb)))))
		if err != nil {
			c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			c.Close()
			return
		}
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		pipe(c, up)
	})

	c := run(t, Config{Words: []string{"dev", "www"}, Domains: []string{"corp.test"},
		Options: Options{Proxy: &url.URL{Scheme: "socks5", Host: proxyAddr}}}, serverTarget(t, srv.URL))
	if got := c.hosts(); !slices.Equal(got, []string{"dev.corp.test"}) {
		t.Fatalf("hits %v (errors %v)", got, c.errs)
	}
}

func TestHostHeader(t *testing.T) {
	for _, tt := range []struct {
		scheme         string
		port, hostPort int
		vhost, want    string
	}{
		{"http", 80, 0, "dev.x", "dev.x"},
		{"https", 443, 0, "dev.x", "dev.x"},
		{"http", 8080, 0, "dev.x", "dev.x:8080"},
		{"http", 8080, 80, "dev.x", "dev.x"},
		{"https", 18443, 8443, "dev.x", "dev.x:8443"},
		{"http", 80, 0, "::1", "[::1]"},
	} {
		c := &client{opts: &Options{HostPort: tt.hostPort}}
		c.t.Scheme, c.t.Port = tt.scheme, tt.port
		if got := c.hostHeader(tt.vhost); got != tt.want {
			t.Errorf("%s:%d host-port %d: got %q, want %q", tt.scheme, tt.port, tt.hostPort, got, tt.want)
		}
	}
}

func TestResponseHeadersAreCapped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hostOnly(r) == "big.x" {
			w.Header().Set("Server", strings.Repeat("a", maxHeaderBytes))
		}
		fmt.Fprint(w, "ok")
	}))
	t.Cleanup(srv.Close)
	ts, err := target.Parse(srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	opts := &Options{Timeout: 5 * time.Second, Path: "/"}
	dial, err := newDialer(opts.Timeout, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := newClient(ts[0], opts, dial, newGate(1, 0), new(atomic.Int64))
	defer c.close()
	if _, err := c.Do(t.Context(), "small.x"); err != nil {
		t.Fatalf("normal response failed: %v", err)
	}
	if _, err := c.Do(t.Context(), "big.x"); err == nil {
		t.Error("response with oversized headers was accepted")
	}
}
