package transport

import (
	"context"
	"net"
	"time"
)

// DefaultTCP is the default TCP transport backed by Go's standard net package.
var DefaultTCP Transport = TCPTransport{}

// TCPTransport implements Transport over standard TCP/IP sockets.
type TCPTransport struct {
	Dialer net.Dialer
	Config net.ListenConfig
}

func (t TCPTransport) Dial(network, address string) (Conn, error) {
	c, err := t.Dialer.Dial(network, address)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (t TCPTransport) DialContext(ctx context.Context, network, address string) (Conn, error) {
	c, err := t.Dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (t TCPTransport) DialTimeout(network, address string, timeout time.Duration) (Conn, error) {
	d := t.Dialer
	d.Timeout = timeout
	c, err := d.Dial(network, address)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (t TCPTransport) Listen(network, address string) (Listener, error) {
	ln, err := t.Config.Listen(context.Background(), network, address)
	if err != nil {
		return nil, err
	}
	return tcpListener{Listener: ln}, nil
}

func (t TCPTransport) ListenContext(ctx context.Context, network, address string) (Listener, error) {
	ln, err := t.Config.Listen(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return tcpListener{Listener: ln}, nil
}

type tcpListener struct {
	net.Listener
}

func (l tcpListener) Accept() (Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return c, nil
}

// WrapNetListener adapts a standard net.Listener to transport.Listener.
func WrapNetListener(l net.Listener) Listener {
	if l == nil {
		return nil
	}
	return tcpListener{Listener: l}
}

// WrapNetConn adapts a standard net.Conn to transport.Conn.
func WrapNetConn(c net.Conn) Conn {
	if c == nil {
		return nil
	}
	return c
}

// WrapNetConns adapts a slice of net.Conn to []transport.Conn.
func WrapNetConns(conns []net.Conn) []Conn {
	if conns == nil {
		return nil
	}
	out := make([]Conn, len(conns))
	for i, c := range conns {
		out[i] = WrapNetConn(c)
	}
	return out
}
