package discovery

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestScanPorts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	open := ln.Addr().(*net.TCPAddr).Port

	// A port that was just open and then closed is very likely free.
	tmp, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := tmp.Addr().(*net.TCPAddr).Port
	tmp.Close()

	got := ScanPorts(context.Background(), "127.0.0.1", []int{closed, open}, 4, time.Second)
	if len(got) != 1 || got[0] != open {
		t.Fatalf("got %v, want [%d]", got, open)
	}
}
