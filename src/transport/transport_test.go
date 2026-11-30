package transport

import (
	"bytes"
	"io"
	"testing"
	"time"
)

func TestTCPTransportListenDialAndDeadline(t *testing.T) {
	ln, err := DefaultTCP.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()

	done := make(chan error, 1)
	go func() {
		serverConn, acceptErr := ln.Accept()
		if acceptErr != nil {
			done <- acceptErr
			return
		}
		defer serverConn.Close()
		buf := make([]byte, 4)
		if _, readErr := io.ReadFull(serverConn, buf); readErr != nil {
			done <- readErr
			return
		}
		_, writeErr := serverConn.Write(bytes.ToUpper(buf))
		done <- writeErr
	}()

	clientConn, err := DefaultTCP.DialTimeout("tcp4", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("DialTimeout failed: %v", err)
	}
	defer clientConn.Close()

	if err := clientConn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetDeadline failed: %v", err)
	}
	if _, err := clientConn.Write([]byte("ping")); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(clientConn, reply); err != nil {
		t.Fatalf("ReadFull failed: %v", err)
	}
	if string(reply) != "PING" {
		t.Fatalf("got %q, want %q", reply, "PING")
	}
	if err := <-done; err != nil {
		t.Fatalf("server error: %v", err)
	}
}
