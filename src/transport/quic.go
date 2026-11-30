package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	// DefaultQUICALPN là mã định danh ALPN riêng cho giao thức croc chạy trên QUIC.
	DefaultQUICALPN = "croc/1"

	// Các giá trị cấu hình QUIC mặc định tối ưu cho truyền file P2P / qua relay
	// với mô hình 1 bidirectional stream tương đương 1 TCP connection:
	// - KeepAlivePeriod (15s): Giữ bảng ánh xạ UDP NAT (thường timeout sau 30-60s)
	//   luôn mở trong lúc chờ đối tác nhập mã PAKE.
	// - MaxIdleTimeout (60s): Chịu được mất gói tạm thời trên mạng di động nhưng
	//   vẫn dọn dẹp kết nối treo trên relay kịp thời.
	// - InitialStreamReceiveWindow (512 KB): Đủ lớn để tránh nghẽn ở giai đoạn khởi đầu.
	// - MaxStreamReceiveWindow (16 MB): Cho phép 1 stream đơn bão hòa băng thông cao
	//   trên đường truyền có RTT lớn (tương đương TCP window scaling).
	// - MaxConnectionReceiveWindow (32 MB): Gấp đôi cửa sổ stream để connection-level
	//   flow control không bao giờ trở thành nút thắt cổ chai của stream duy nhất.
	DefaultQUICKeepAlivePeriod            = 15 * time.Second
	DefaultQUICMaxIdleTimeout             = 60 * time.Second
	DefaultQUICInitialStreamReceiveWindow = 512 * 1024
	DefaultQUICMaxStreamReceiveWindow     = 16 * 1024 * 1024
	DefaultQUICMaxConnectionReceiveWindow = 32 * 1024 * 1024
)

// QUICConfig chứa các tùy chọn khởi tạo cho QUICTransport.
type QUICConfig struct {
	ALPN                       string
	TLSConfig                  *tls.Config
	QUICConfig                 *quic.Config
	CertFingerprintSHA256      string
	KeepAlivePeriod            time.Duration
	MaxIdleTimeout             time.Duration
	InitialStreamReceiveWindow uint64
	MaxStreamReceiveWindow     uint64
	MaxConnectionReceiveWindow uint64
}

// DefaultQUICTransportConfig trả về bộ cấu hình QUIC tiêu chuẩn của croc.
func DefaultQUICTransportConfig() QUICConfig {
	return QUICConfig{
		ALPN:                       DefaultQUICALPN,
		KeepAlivePeriod:            DefaultQUICKeepAlivePeriod,
		MaxIdleTimeout:             DefaultQUICMaxIdleTimeout,
		InitialStreamReceiveWindow: DefaultQUICInitialStreamReceiveWindow,
		MaxStreamReceiveWindow:     DefaultQUICMaxStreamReceiveWindow,
		MaxConnectionReceiveWindow: DefaultQUICMaxConnectionReceiveWindow,
	}
}

// QUICTransport triển khai interface Transport sử dụng quic-go với đúng 1 bidirectional
// stream cho mỗi kết nối logic để so sánh công bằng với mô hình 1 TCP connection.
type QUICTransport struct {
	cfg QUICConfig
}

// NewQUICTransport tạo một instance QUICTransport với cấu hình được chuẩn hóa.
func NewQUICTransport(cfg QUICConfig) *QUICTransport {
	def := DefaultQUICTransportConfig()
	if cfg.ALPN == "" {
		cfg.ALPN = def.ALPN
	}
	if cfg.KeepAlivePeriod <= 0 {
		cfg.KeepAlivePeriod = def.KeepAlivePeriod
	}
	if cfg.MaxIdleTimeout <= 0 {
		cfg.MaxIdleTimeout = def.MaxIdleTimeout
	}
	if cfg.InitialStreamReceiveWindow == 0 {
		cfg.InitialStreamReceiveWindow = def.InitialStreamReceiveWindow
	}
	if cfg.MaxStreamReceiveWindow == 0 {
		cfg.MaxStreamReceiveWindow = def.MaxStreamReceiveWindow
	}
	if cfg.MaxConnectionReceiveWindow == 0 {
		cfg.MaxConnectionReceiveWindow = def.MaxConnectionReceiveWindow
	}
	return &QUICTransport{cfg: cfg}
}

func (t *QUICTransport) Name() string {
	return "quic"
}

func (t *QUICTransport) quicEngineConfig() *quic.Config {
	if t.cfg.QUICConfig != nil {
		return t.cfg.QUICConfig.Clone()
	}
	return &quic.Config{
		KeepAlivePeriod:            t.cfg.KeepAlivePeriod,
		MaxIdleTimeout:             t.cfg.MaxIdleTimeout,
		InitialStreamReceiveWindow: t.cfg.InitialStreamReceiveWindow,
		MaxStreamReceiveWindow:     t.cfg.MaxStreamReceiveWindow,
		MaxConnectionReceiveWindow: t.cfg.MaxConnectionReceiveWindow,
	}
}

func (t *QUICTransport) clientTLSConfig() *tls.Config {
	if t.cfg.TLSConfig != nil {
		cloned := t.cfg.TLSConfig.Clone()
		if len(cloned.NextProtos) == 0 {
			cloned.NextProtos = []string{t.cfg.ALPN}
		}
		return cloned
	}

	expectedPin := normalizeFingerprint(t.cfg.CertFingerprintSHA256)

	// Bảo mật TLS & Trade-off:
	// Trong croc, người gửi và người nhận chỉ chia sẻ một mã bí mật ngắn (PAKE secret),
	// không có hạ tầng PKI/CA hay chứng chỉ cố định được phân phối trước cho relay công cộng.
	// Toàn bộ tính bí mật và toàn vẹn dữ liệu thực sự được đảm bảo ở tầng ứng dụng thông qua
	// giao thức trao đổi khóa PAKE và mã hóa đầu-cuối (end-to-end encryption) trước khi gửi
	// qua transport.Conn — relay không thể giải mã nội dung.
	//
	// Trade-off:
	// - Bật InsecureSkipVerify: true giúp kết nối không cần cấu hình cert trước (zero-config UX),
	//   nhưng kẻ tấn công MITM ở tầng vận chuyển có thể quan sát metadata ngoài (như Room ID)
	//   hoặc ngắt kết nối (DoS).
	// - Khi người dùng chỉ định CertFingerprintSHA256, VerifyPeerCertificate sẽ ghim (pin)
	//   chứng chỉ của relay để chống cả MITM tầng vận chuyển.
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true, // Có chủ đích: bảo mật đầu-cuối nằm ở PAKE + mã hóa tầng ứng dụng.
		NextProtos:         []string{t.cfg.ALPN},
		MinVersion:         tls.VersionTLS13,
	}

	if expectedPin != "" {
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("quic: server presented no certificates")
			}
			sum := sha256.Sum256(rawCerts[0])
			actual := hex.EncodeToString(sum[:])
			if actual != expectedPin {
				return fmt.Errorf("quic: certificate fingerprint mismatch: got %s, want %s", actual, expectedPin)
			}
			return nil
		}
	}

	return tlsCfg
}

func (t *QUICTransport) serverTLSConfig() (*tls.Config, error) {
	if t.cfg.TLSConfig != nil {
		cloned := t.cfg.TLSConfig.Clone()
		if len(cloned.NextProtos) == 0 {
			cloned.NextProtos = []string{t.cfg.ALPN}
		}
		return cloned, nil
	}

	cert, _, err := GenerateSelfSignedECDSACert()
	if err != nil {
		return nil, err
	}

	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{t.cfg.ALPN},
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// GenerateSelfSignedECDSACert sinh động cặp khóa ECDSA P-256 và chứng chỉ X.509 tự ký
// trong bộ nhớ khi relay khởi động, trả về chứng chỉ kèm mã băm SHA-256 dạng hex.
func GenerateSelfSignedECDSACert() (tls.Certificate, string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("quic: generate ECDSA P-256 key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("quic: generate serial number: %w", err)
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   "croc-quic-relay",
			Organization: []string{"croc"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("quic: create self-signed certificate: %w", err)
	}

	sum := sha256.Sum256(derBytes)
	fingerprint := hex.EncodeToString(sum[:])

	cert := tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  priv,
	}
	return cert, fingerprint, nil
}

func normalizeFingerprint(fp string) string {
	cleaned := strings.ReplaceAll(strings.TrimSpace(fp), ":", "")
	return strings.ToLower(cleaned)
}

// Dial kết nối tới địa chỉ UDP của server/relay và mở 1 bidirectional stream duy nhất.
func (t *QUICTransport) Dial(ctx context.Context, network, address string) (Conn, error) {
	if network != "" && !strings.HasPrefix(network, "udp") && !strings.HasPrefix(network, "quic") {
		return nil, fmt.Errorf("quic: unsupported network %q", network)
	}

	qConn, err := quic.DialAddr(ctx, address, t.clientTLSConfig(), t.quicEngineConfig())
	if err != nil {
		return nil, err
	}

	stream, err := qConn.OpenStreamSync(ctx)
	if err != nil {
		_ = qConn.CloseWithError(0, "failed to open initial stream")
		return nil, err
	}

	return &quicStreamConn{
		conn:   qConn,
		stream: stream,
	}, nil
}

// Listen mở socket UDP tại address và trả về Listener chấp nhận 1 bidirectional stream
// cho mỗi phiên QUIC được thiết lập.
func (t *QUICTransport) Listen(network, address string) (Listener, error) {
	if network != "" && !strings.HasPrefix(network, "udp") && !strings.HasPrefix(network, "quic") {
		return nil, fmt.Errorf("quic: unsupported network %q", network)
	}

	tlsCfg, err := t.serverTLSConfig()
	if err != nil {
		return nil, err
	}

	qListener, err := quic.ListenAddr(address, tlsCfg, t.quicEngineConfig())
	if err != nil {
		return nil, err
	}

	return &quicListener{
		listener:      qListener,
		acceptTimeout: 10 * time.Second,
		closedCh:      make(chan struct{}),
	}, nil
}

type quicListener struct {
	listener      *quic.Listener
	acceptTimeout time.Duration
	closeOnce     sync.Once
	closedCh      chan struct{}
}

func (l *quicListener) Accept() (Conn, error) {
	for {
		select {
		case <-l.closedCh:
			return nil, net.ErrClosed
		default:
		}

		qConn, err := l.listener.Accept(context.Background())
		if err != nil {
			return nil, err
		}

		streamCtx, cancel := context.WithTimeout(context.Background(), l.acceptTimeout)
		stream, err := qConn.AcceptStream(streamCtx)
		cancel()
		if err != nil {
			_ = qConn.CloseWithError(0, "missing initial bidirectional stream")
			continue
		}

		return &quicStreamConn{
			conn:   qConn,
			stream: stream,
		}, nil
	}
}

func (l *quicListener) Close() error {
	var closeErr error
	l.closeOnce.Do(func() {
		close(l.closedCh)
		closeErr = l.listener.Close()
	})
	return closeErr
}

func (l *quicListener) Addr() net.Addr {
	return l.listener.Addr()
}

// quicStreamConn ánh xạ 1 bidirectional QUIC stream + 1 QUIC connection thành transport.Conn.
type quicStreamConn struct {
	conn      *quic.Conn
	stream    *quic.Stream
	closeOnce sync.Once
}

func (c *quicStreamConn) Read(b []byte) (int, error) {
	return c.stream.Read(b)
}

func (c *quicStreamConn) Write(b []byte) (int, error) {
	return c.stream.Write(b)
}

func (c *quicStreamConn) Close() error {
	var closeErr error
	c.closeOnce.Do(func() {
		// Đóng chiều ghi của stream (gửi FIN) và hủy chiều đọc đang chờ
		streamErr := c.stream.Close()
		c.stream.CancelRead(0)

		// Cho phép các khung STREAM/FIN cuối cùng thoát khỏi buffer trước khi gửi CONNECTION_CLOSE
		time.Sleep(10 * time.Millisecond)

		connErr := c.conn.CloseWithError(0, "closed")
		if streamErr != nil {
			closeErr = streamErr
		} else {
			closeErr = connErr
		}
	})
	return closeErr
}

func (c *quicStreamConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *quicStreamConn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

func (c *quicStreamConn) SetDeadline(t time.Time) error {
	return c.stream.SetDeadline(t)
}

func (c *quicStreamConn) SetReadDeadline(t time.Time) error {
	return c.stream.SetReadDeadline(t)
}

func (c *quicStreamConn) SetWriteDeadline(t time.Time) error {
	return c.stream.SetWriteDeadline(t)
}
