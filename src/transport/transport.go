package transport

import (
	"context"
	"io"
	"net"
	"time"
)

// Conn đại diện cho một kết nối hoặc stream hai chiều có hỗ trợ deadline.
// Mọi net.Conn đều thỏa mãn trực tiếp interface này, đồng thời cho phép
// bọc các stream đa kênh (như QUIC stream) mà không phụ thuộc vào socket OS.
type Conn interface {
	io.ReadWriteCloser
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

// Listener đại diện cho một điểm lắng nghe kết nối đến.
type Listener interface {
	Accept() (Conn, error)
	Close() error
	Addr() net.Addr
}

// Dialer mở kết nối đi tới địa chỉ đích.
type Dialer interface {
	Dial(network, address string) (Conn, error)
	DialContext(ctx context.Context, network, address string) (Conn, error)
	DialTimeout(network, address string, timeout time.Duration) (Conn, error)
}

// Transport gom nhóm khả năng Dial và Listen cho một tầng truyền tải.
type Transport interface {
	Dialer
	Listen(network, address string) (Listener, error)
	ListenContext(ctx context.Context, network, address string) (Listener, error)
}
