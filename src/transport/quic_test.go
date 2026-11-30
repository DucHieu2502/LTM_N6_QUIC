package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"io"
	"strings"
	"testing"
	"time"
)

func TestQUICDialListenAndRoundTrip(t *testing.T) {
	tr := NewQUICTransport(QUICConfig{})

	ln, err := tr.Listen("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()

	payload := make([]byte, 256*1024) // 256 KB round-trip test
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read failed: %v", err)
	}

	serverErr := make(chan error, 1)
	go func() {
		srvConn, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer srvConn.Close()

		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(srvConn, buf); err != nil {
			serverErr <- err
			return
		}
		if _, err := srvConn.Write(buf); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cliConn, err := tr.Dial(ctx, "udp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer cliConn.Close()

	if _, err := cliConn.Write(payload); err != nil {
		t.Fatalf("client Write failed: %v", err)
	}

	echoed := make([]byte, len(payload))
	if _, err := io.ReadFull(cliConn, echoed); err != nil {
		t.Fatalf("client ReadFull failed: %v", err)
	}

	if err := <-serverErr; err != nil {
		t.Fatalf("server handler failed: %v", err)
	}

	if !bytes.Equal(payload, echoed) {
		t.Fatal("round-trip payload mismatch")
	}
}

func TestQUICFingerprintPinning(t *testing.T) {
	cert, fingerprint, err := GenerateSelfSignedECDSACert()
	if err != nil {
		t.Fatalf("GenerateSelfSignedECDSACert failed: %v", err)
	}

	serverCfg := QUICConfig{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{DefaultQUICALPN},
		},
	}
	serverTr := NewQUICTransport(serverCfg)
	ln, err := serverTr.Listen("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1. Fingerprint đúng phải kết nối thành công
	validClient := NewQUICTransport(QUICConfig{
		CertFingerprintSHA256: fingerprint,
	})
	conn, err := validClient.Dial(ctx, "udp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial with valid fingerprint failed: %v", err)
	}
	_ = conn.Close()

	// 2. Fingerprint sai phải bị từ chối
	invalidClient := NewQUICTransport(QUICConfig{
		CertFingerprintSHA256: strings.Repeat("0", 64),
	})
	if badConn, err := invalidClient.Dial(ctx, "udp", ln.Addr().String()); err == nil {
		_ = badConn.Close()
		t.Fatal("Dial with invalid fingerprint succeeded unexpectedly")
	}
}
