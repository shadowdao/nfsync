package daemon

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// childMode is set in the re-executed test binary that plays P2.
const childEnv = "NFSYNC_TEST_UPGRADE_CHILD"

// runChild serves "child" on the inherited socket, or fails on purpose.
func runChild() {
	in, err := TakeInherited()
	if err != nil || in == nil {
		os.Exit(3)
	}
	if os.Getenv(childEnv) == "fail" {
		in.Ready(errors.New("config rejected"))
		os.Exit(1)
	}
	ln, ok := in.Take("127.0.0.1:test")
	pc, okUDP := in.TakePacket("udp/127.0.0.1:test")
	if !ok || !okUDP || string(in.State) != "state-from-p1" {
		in.Ready(errors.New("missing socket or state"))
		os.Exit(1)
	}
	in.CloseUnused()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, "child\n")
			c.Close()
		}
	}()
	go func() {
		buf := make([]byte, 100)
		for {
			_, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo([]byte("child"), from)
		}
	}()
	in.Ready(nil)
	time.Sleep(10 * time.Second) // the test kills us
	os.Exit(0)
}

func serve(ln net.Listener, name string, wg *sync.WaitGroup) {
	defer wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		io.WriteString(c, name+"\n")
		c.Close()
	}
}

func ask(addr string) (string, error) {
	c, err := net.DialTimeout("tcp4", addr, time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	b, err := io.ReadAll(c)
	return strings.TrimSpace(string(b)), err
}

func TestUpgradeHandsOverSockets(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	var wg sync.WaitGroup
	wg.Add(1)
	go serve(ln, "parent", &wg)

	// Clients connect continuously during the whole handoff; none may fail.
	var failures, served atomic.Int64
	stop := make(chan struct{})
	var cwg sync.WaitGroup
	for i := 0; i < 4; i++ {
		cwg.Add(1)
		go func() {
			defer cwg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if who, err := ask(addr); err != nil || (who != "parent" && who != "child") {
					failures.Add(1)
				} else {
					served.Add(1)
				}
			}
		}()
	}
	time.Sleep(100 * time.Millisecond)

	f, err := ln.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	// A UDP listener's socket goes over too.
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	uf, err := pc.File()
	if err != nil {
		t.Fatal(err)
	}
	udpAddr := pc.LocalAddr().(*net.UDPAddr)
	pc.Close() // the socket lives on in uf
	os.Setenv(childEnv, "ok")
	defer os.Unsetenv(childEnv)
	child, err := StartUpgrade(context.Background(), os.Args[0], []string{"-test.run=^$"},
		map[string]*os.File{"127.0.0.1:test": f, "udp/127.0.0.1:test": uf}, []byte("state-from-p1"))
	f.Close()
	uf.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { child.Cmd.Process.Kill(); child.Cmd.Wait() }()
	// P1 stops accepting: its copy of the socket closes, the socket stays.
	ln.Close()
	wg.Wait()
	time.Sleep(200 * time.Millisecond)
	close(stop)
	cwg.Wait()
	if failures.Load() != 0 {
		t.Fatalf("%d of %d connections failed during the handoff", failures.Load(), failures.Load()+served.Load())
	}
	for i := 0; i < 5; i++ {
		if who, err := ask(addr); err != nil || who != "child" {
			t.Fatalf("after the handoff: %q, %v", who, err)
		}
	}
	uc, err := net.DialUDP("udp4", nil, udpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	uc.Write([]byte("who"))
	uc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 100)
	if n, err := uc.Read(buf); err != nil || string(buf[:n]) != "child" {
		t.Fatalf("UDP after the handoff: %q, %v", buf[:n], err)
	}
	t.Logf("%d connections served across the handoff", served.Load())
}

func TestUpgradeFailureKeepsParent(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	go serve(ln, "parent", &wg)
	f, _ := ln.(*net.TCPListener).File()
	os.Setenv(childEnv, "fail")
	defer os.Unsetenv(childEnv)
	_, err = StartUpgrade(context.Background(), os.Args[0], []string{"-test.run=^$"},
		map[string]*os.File{"127.0.0.1:test": f}, nil)
	f.Close()
	if err == nil || !strings.Contains(err.Error(), "config rejected") {
		t.Fatalf("StartUpgrade = %v", err)
	}
	if who, err := ask(ln.Addr().String()); err != nil || who != "parent" {
		t.Fatalf("parent not serving after a failed upgrade: %q %v", who, err)
	}
	ln.Close()
	wg.Wait()
}
