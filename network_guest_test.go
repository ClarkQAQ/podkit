package podkit_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/network"
	"github.com/ClarkQAQ/podkit/network/wisp"
)

func TestGuestHTTPTransport(t *testing.T) {
	vm := open(t, podkit.Config{MemoryMiB: 128})
	res := shell(t, vm, `cat >/tmp/serve <<'EOF'
#!/bin/sh
cr=$(printf '\r')
while IFS= read -r line && [ "$line" != "$cr" ]; do :; done
printf 'HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nfrom-alpine\n'
EOF
chmod +x /tmp/serve
nc -l -s 127.0.0.1 -p 8080 -e /tmp/serve </dev/null >/dev/null 2>&1 &
while ! grep -q ':1F90 ' /proc/net/tcp; do kill -0 $! || exit 1; sleep 0.01; done`)
	if res.ExitCode != 0 {
		t.Fatalf("guest listener: %s", res.Stderr)
	}
	transport := vm.HTTPTransport()
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	resp, err := client.Get("http://guest:8080/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || string(b) != "from-alpine\n" {
		t.Fatalf("guest HTTP status %d, body %q, error %v", resp.StatusCode, b, err)
	}
}

func TestGuestWisp(t *testing.T) {
	ws := httptest.NewServer(websocket.Handler(func(c *websocket.Conn) {
		defer c.Close()
		c.SetDeadline(time.Now().Add(8 * time.Second))
		if err := websocket.Message.Send(c, []byte{3, 0, 0, 0, 0, 16, 0, 0, 0}); err != nil {
			return
		}
		var b []byte
		if err := websocket.Message.Receive(c, &b); err != nil {
			return
		}
		if len(b) < 8 || b[0] != 1 || b[5] != 1 || b[6] != 80 || b[7] != 0 || string(b[8:]) != "remote.invalid" {
			t.Errorf("Wisp CONNECT %x", b)
			return
		}
		var req strings.Builder
		for !strings.Contains(req.String(), "\r\n\r\n") {
			if err := websocket.Message.Receive(c, &b); err != nil {
				return
			}
			if len(b) < 5 || b[0] != 2 {
				t.Errorf("Wisp DATA %x", b)
				return
			}
			req.Write(b[5:])
		}
		if !strings.HasPrefix(req.String(), "GET /hello ") {
			t.Errorf("request %q", req.String())
			return
		}
		reply := append(b[:5], "HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\nWisp"...)
		if err := websocket.Message.Send(c, reply); err != nil {
			t.Error(err)
		}
	}))
	defer ws.Close()
	client, err := wisp.New("ws" + strings.TrimPrefix(ws.URL, "http") + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	vm := open(t, podkit.Config{Network: &network.Config{Transport: client, RemoteDNS: true}})
	res := shell(t, vm, "wget -T 5 -qO- http://remote.invalid/hello")
	if res.ExitCode != 0 || string(res.Stdout) != "Wisp" {
		t.Fatalf("wget %+v", res)
	}
}

func TestGuestSOCKS5(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	proxy := make(chan error, 1)
	go func() {
		proxy <- func() error {
			c, e := l.Accept()
			if e != nil {
				return e
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(8 * time.Second))
			read := func(n int) ([]byte, error) { b := make([]byte, n); _, e := io.ReadFull(c, b); return b, e }
			h, e := read(2)
			if e != nil {
				return e
			}
			if h[0] != 5 {
				return fmt.Errorf("SOCKS version %d", h[0])
			}
			if _, e = read(int(h[1])); e != nil {
				return e
			}
			if _, e = c.Write([]byte{5, 0}); e != nil {
				return e
			}
			h, e = read(5)
			if e != nil {
				return e
			}
			if h[1] != 1 || h[3] != 3 {
				return fmt.Errorf("expected SOCKS domain CONNECT, got %v", h)
			}
			name, e := read(int(h[4]))
			if e != nil {
				return e
			}
			if string(name) != "guest-proxy.invalid" {
				return fmt.Errorf("unexpected DNS name %s", name)
			}
			p, e := read(2)
			if e != nil {
				return e
			}
			if p[0] != 0 || p[1] != 80 {
				return fmt.Errorf("port %v", p)
			}
			if _, e = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80}); e != nil {
				return e
			}
			r := bufio.NewReader(c)
			for {
				line, e := r.ReadString('\n')
				if e != nil {
					return e
				}
				if line == "\r\n" {
					break
				}
			}
			const body = "through-go-socks5"
			_, e = io.WriteString(c, "HTTP/1.0 200 OK\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"+body)
			return e
		}()
	}()
	v := open(t, podkit.Config{MemoryMiB: 128, Network: &network.Config{Mode: network.SOCKS5, ProxyURL: "socks5://" + l.Addr().String()}})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	r, err := v.Exec(ctx, podkit.Command{Path: "/bin/busybox", Args: []string{"wget", "-T", "5", "-qO-", "http://guest-proxy.invalid/"}}, nil)
	if err != nil || r.ExitCode != 0 || string(r.Stdout) != "through-go-socks5" {
		t.Fatalf("wget %+v %v", r, err)
	}
	if err = <-proxy; err != nil {
		t.Fatal(err)
	}
}
