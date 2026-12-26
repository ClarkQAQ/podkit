package podkit_test

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/testguest"
)

func TestPublishTCP(t *testing.T) {
	vm := open(t, podkit.Config{})
	port, err := vm.Publish("tcp", "127.0.0.1:0", 8080)
	if err != nil {
		t.Fatal(err)
	}
	defer port.Close()
	addr := port.Addr().(*net.TCPAddr)
	if addr.Port == 0 || !addr.IP.IsLoopback() {
		t.Fatalf("host address %v", addr)
	}
	if _, err := vm.Publish("tcp", addr.String(), 8080); err == nil {
		t.Fatal("bound busy port")
	}
	res := shell(t, vm, `cat >/tmp/reply <<'EOF'
#!/bin/sh
body=$(cat)
printf 'received %s' "$body"
EOF
chmod +x /tmp/reply
nc -l -s 127.0.0.1 -p 8080 -e /tmp/reply </dev/null >/dev/null 2>&1 &
while ! grep -q ':1F90 ' /proc/net/tcp; do kill -0 $! || exit 1; sleep 0.01; done`)
	if res.ExitCode != 0 {
		t.Fatalf("guest listener: %s", res.Stderr)
	}
	c, err := net.DialTCP("tcp", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(c)
	if err != nil || string(reply) != "received hello" {
		t.Fatalf("response after CloseWrite: %q, %v", reply, err)
	}
	if err := port.Close(); err != nil {
		t.Fatal(err)
	}
	p, err := vm.Publish("tcp", addr.String(), 8080)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
}

func TestPublishClose(t *testing.T) {
	vm := open(t, podkit.Config{})
	if _, err := vm.Publish("tcp", "127.0.0.1:0", 0); err == nil {
		t.Fatal("accepted zero guest port")
	}
	if _, err := vm.Publish("icmp", "127.0.0.1:0", 1); err == nil {
		t.Fatal("accepted unsupported protocol")
	}
	tcp, err := vm.Publish("tcp", "127.0.0.1:0", 8080)
	if err != nil {
		t.Fatal(err)
	}
	udp, err := vm.Publish("udp", "127.0.0.1:0", 8080)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, proto := range []string{"tcp", "udp"} {
		for range 5 {
			wg.Go(func() {
				p, err := vm.Publish(proto, "127.0.0.1:0", 8080)
				if err != nil {
					if !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
						t.Error(err)
					}
					return
				}
				if err := p.Close(); err != nil {
					t.Error(err)
				}
			})
		}
	}
	if err := vm.Close(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	l, err := net.Listen("tcp", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	u, err := net.ListenPacket("udp", udp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	u.Close()
	if _, err := vm.Publish("tcp", "127.0.0.1:0", 8080); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("publish after close: %v", err)
	}
}

func TestPublishCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	vm, err := podkit.Open(ctx, podkit.Config{Platform: podkit.LinuxARM64, RootFS: testguest.Open(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer vm.Close()
	p, err := vm.Publish("udp", "127.0.0.1:0", 1234)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vm.Publish("udp", p.Addr().String(), 4321); err == nil {
		t.Fatal("bound busy UDP port")
	}
	cancel()
	deadline := time.Now().Add(3 * time.Second)
	for {
		l, err := net.ListenPacket("udp", p.Addr().String())
		if err == nil {
			l.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
}
