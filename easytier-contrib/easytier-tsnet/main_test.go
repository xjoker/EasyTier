package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/tun"
)

// Match the IPv4 and IPv6 wire vectors in gateway/fabric.rs.
func fabricWireVectors(t *testing.T) [][]byte {
	t.Helper()
	var vectors [][]byte
	for _, encoded := range []string{
		"01010000001c4500001c0000000040118e9ac0000201c63364021f901f9100080000",
		"010200000030600000000008114020010db800000000000000000000000120010db80000000000000000000000021f901f9100086548",
	} {
		wire, err := hex.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		vectors = append(vectors, wire)
	}
	return vectors
}

func TestFabricFrameWireParity(t *testing.T) {
	for _, wire := range fabricWireVectors(t) {
		frame := FabricFrame{Version: 1, Kind: wire[1], Payload: wire[6:]}
		var encoded bytes.Buffer
		if err := writeFabricFrame(&encoded, new(sync.Mutex), frame); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(encoded.Bytes(), wire) {
			t.Fatalf("encoded frame = %x, want %x", encoded.Bytes(), wire)
		}

		decoded, err := readFabricFrame(bytes.NewReader(wire))
		if err != nil || decoded.Version != frame.Version || decoded.Kind != frame.Kind || !bytes.Equal(decoded.Payload, frame.Payload) {
			t.Fatalf("decoded frame = %+v, %v, want %+v", decoded, err, frame)
		}
	}
}

func TestFabricFrameEOF(t *testing.T) {
	wire := fabricWireVectors(t)[0]
	for _, tc := range []struct {
		name string
		size int
		want error
	}{
		{"between frames", 0, io.EOF},
		{"partial header", 5, io.ErrUnexpectedEOF},
		{"missing payload", 6, io.ErrUnexpectedEOF},
		{"partial payload", len(wire) - 1, io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := readFabricFrame(bytes.NewReader(wire[:tc.size])); !errors.Is(err, tc.want) {
				t.Fatalf("read error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestFabricTunUnixPacketPump(t *testing.T) {
	// A short directory name keeps the socket path within sockaddr_un limits.
	dir, err := os.MkdirTemp("", "etf-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "f.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	deadline, _ := ctx.Deadline()
	if err := listener.SetDeadline(deadline); err != nil {
		cancel()
		t.Fatal(err)
	}
	devices := make(chan tun.Device)
	done := make(chan error, 1)
	go func() {
		done <- runFabric(ctx, socket, defaultTunMTU, func(sessionCtx context.Context, ft *fabricTun) error {
			select {
			case devices <- ft:
				<-sessionCtx.Done()
			case <-sessionCtx.Done():
			}
			return nil
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("fabric pump shutdown: %v", err)
			}
		case <-time.After(time.Second):
			t.Error("fabric pump did not shut down")
		}
	})
	accept := func() (tun.Device, *net.UnixConn) {
		t.Helper()
		peer, err := listener.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { peer.Close() })
		if err := peer.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		select {
		case device := <-devices:
			return device, peer
		case <-ctx.Done():
			t.Fatal("fabric pump did not attach a TUN device")
			return nil, nil
		}
	}

	device, peer := accept()
	vectors := fabricWireVectors(t)
	for _, wire := range vectors {
		exchangeFabricPacket(t, device, peer, wire)
	}

	oversized := make([]byte, 65536)
	oversized[0] = 0x45
	if n, err := device.Write([][]byte{oversized}, 0); err == nil || n != 0 {
		t.Fatalf("oversized TUN write = %d, %v, want zero packets and an error", n, err)
	}
	// A valid write after rejection also checks that no oversized header leaked.
	exchangeFabricPacket(t, device, peer, vectors[0])

	if _, err := peer.Write(vectors[0]); err != nil {
		t.Fatal(err)
	}
	smallSlab := make([]byte, 2*tun.ReadPacketSpacing)
	if n, err := device.Read(smallSlab, make([]tun.ReadPacket, 1)); !errors.Is(err, tun.ErrTooManySegments) || n != 0 {
		t.Fatalf("short TUN read = %d, %v, want ErrTooManySegments", n, err)
	}

	if _, err := peer.Write(vectors[1]); err != nil {
		t.Fatal(err)
	}
	if err := peer.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	assertFabricSocketEOF(t, peer)
	assertTunPacket(t, device, vectors[1][6:])
	assertTunClosed(t, device)

	device, peer = accept()
	exchangeFabricPacket(t, device, peer, vectors[1])
	// The 65,536-byte length is rejected without waiting for its payload.
	if _, err := peer.Write([]byte{1, 1, 0, 1, 0, 0}); err != nil {
		t.Fatal(err)
	}
	assertFabricSocketEOF(t, peer)
	assertTunClosed(t, device)

	device, peer = accept()
	exchangeFabricPacket(t, device, peer, vectors[0])
	cancel()
	assertFabricSocketEOF(t, peer)
	assertTunClosed(t, device)
}

func exchangeFabricPacket(t *testing.T, device tun.Device, peer *net.UnixConn, wire []byte) {
	t.Helper()
	packet := wire[6:]
	withHeadroom := append([]byte{0xff, 0xfe}, packet...)
	if n, err := device.Write([][]byte{withHeadroom}, 2); err != nil || n != 1 {
		t.Fatalf("TUN write = %d, %v, want one packet", n, err)
	}
	got := make([]byte, len(wire))
	if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(got, wire) {
		t.Fatalf("peer read = %x, %v, want %x", got, err, wire)
	}
	for _, part := range [][]byte{wire[:3], wire[3:]} {
		if _, err := peer.Write(part); err != nil {
			t.Fatal(err)
		}
	}
	assertTunPacket(t, device, packet)
}

func assertTunPacket(t *testing.T, device tun.Device, want []byte) {
	t.Helper()
	slab := make([]byte, 2*tun.ReadPacketSpacing+len(want))
	var packets [1]tun.ReadPacket
	if n, err := device.Read(slab, packets[:]); err != nil || n != 1 {
		t.Fatalf("TUN read = %d, %v, want one packet", n, err)
	}
	packet := packets[0]
	if packet.Offset != tun.ReadPacketSpacing || packet.Size != len(want) {
		t.Fatalf("TUN packet descriptor = %+v, want offset %d and size %d", packet, tun.ReadPacketSpacing, len(want))
	}
	if got := slab[packet.Offset : packet.Offset+packet.Size]; !bytes.Equal(got, want) {
		t.Fatalf("TUN packet = %x, want %x", got, want)
	}
}

func assertFabricSocketEOF(t *testing.T, peer *net.UnixConn) {
	t.Helper()
	var buf [1]byte
	if n, err := peer.Read(buf[:]); !errors.Is(err, io.EOF) || n != 0 {
		t.Fatalf("peer read = %d, %v, want EOF", n, err)
	}
}

func assertTunClosed(t *testing.T, device tun.Device) {
	t.Helper()
	slab := make([]byte, 2*tun.ReadPacketSpacing+defaultTunMTU)
	if n, err := device.Read(slab, make([]tun.ReadPacket, 1)); !errors.Is(err, os.ErrClosed) || n != 0 {
		t.Fatalf("TUN read = %d, %v, want closed device", n, err)
	}
}

func TestFabricPeerSyncEmptyList(t *testing.T) {
	conn, peer := net.Pipe()
	t.Cleanup(func() { peer.Close() })
	device := newFabricTun(conn, defaultTunMTU)
	t.Cleanup(func() { device.Close() })
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	sent := make(chan error, 1)
	go func() { sent <- device.SendPeerSync(PeerSyncPayload{}) }()
	frame, err := readFabricFrame(peer)
	if err != nil || frame.Kind != frameKindControlPeerSync || string(frame.Payload) != `{"peers":[]}` {
		t.Fatalf("peer sync = %+v, %v, want empty peers array", frame, err)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
}
