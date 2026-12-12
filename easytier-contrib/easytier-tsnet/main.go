// Command easytier-tsnet is an optional, standalone userspace Tailscale sidecar
// that bridges raw L3 IPv4/IPv6 packets and Tailnet peer metadata directly to
// EasyTier over the `easytier-fabric` Unix domain socket protocol (zero dual-TUN).
//
// DERP and Tailscale Control plane traffic honors HTTP_PROXY / HTTPS_PROXY /
// ALL_PROXY (or the -proxy flag), allowing traffic to egress via EasyTier's
// local SOCKS5 portal -> [[zone_proxy]] without kernel routing loops.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/tsnet"
)

const (
	fabricProtocolVersion uint8 = 1
	fabricHeaderLen             = 6
	fabricMaxMTU                = 65535
	defaultTunMTU               = 1280

	frameKindDataV4          uint8 = 1
	frameKindDataV6          uint8 = 2
	frameKindControlPeerSync uint8 = 3
	frameKindHeartbeat       uint8 = 4
)

// FabricFrame mirrors easytier_core::gateway::fabric::FabricFrame.
type FabricFrame struct {
	Version uint8
	Kind    uint8
	Payload []byte
}

// PeerMetadata mirrors easytier_core::gateway::fabric::FabricPeerMetadata.
type PeerMetadata struct {
	IP       string   `json:"ip"`
	Hostname string   `json:"hostname"`
	Tags     []string `json:"tags,omitempty"`
	User     string   `json:"user,omitempty"`
}

// PeerSyncPayload mirrors easytier_core::gateway::fabric::FabricPeerSyncPayload.
type PeerSyncPayload struct {
	Peers     []PeerMetadata `json:"peers"`
	DNSSuffix string         `json:"dns_suffix,omitempty"`
}

func writeFabricFrame(w io.Writer, mu *sync.Mutex, frame FabricFrame) error {
	if frame.Version != fabricProtocolVersion {
		return fmt.Errorf("unsupported fabric protocol version: %d", frame.Version)
	}
	if len(frame.Payload) > fabricMaxMTU {
		return fmt.Errorf("fabric payload length %d exceeds max MTU %d", len(frame.Payload), fabricMaxMTU)
	}
	var hdr [fabricHeaderLen]byte
	hdr[0] = frame.Version
	hdr[1] = frame.Kind
	binary.BigEndian.PutUint32(hdr[2:6], uint32(len(frame.Payload)))

	mu.Lock()
	defer mu.Unlock()
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(frame.Payload) > 0 {
		if _, err := w.Write(frame.Payload); err != nil {
			return err
		}
	}
	return nil
}

func readFabricFrame(r io.Reader) (FabricFrame, error) {
	var hdr [fabricHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return FabricFrame{}, err
	}
	version := hdr[0]
	if version != fabricProtocolVersion {
		return FabricFrame{}, fmt.Errorf("unsupported fabric protocol version: %d", version)
	}
	kind := hdr[1]
	length := binary.BigEndian.Uint32(hdr[2:6])
	if length > fabricMaxMTU {
		return FabricFrame{}, fmt.Errorf("fabric payload length %d exceeds max MTU %d", length, fabricMaxMTU)
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return FabricFrame{}, err
		}
	}
	return FabricFrame{
		Version: version,
		Kind:    kind,
		Payload: payload,
	}, nil
}

// fabricTun implements wireguard-go's tun.Device interface in pure userspace,
// forwarding raw L3 IPv4/IPv6 packets over the easytier-fabric Unix socket.
type fabricTun struct {
	conn    net.Conn
	writeMu sync.Mutex
	mtu     int
	events  chan tun.Event
	inCh    chan []byte
	closed  chan struct{}
	once    sync.Once
}

var _ tun.Device = (*fabricTun)(nil)

func newFabricTun(conn net.Conn, mtu int) *fabricTun {
	if mtu <= 0 || mtu > fabricMaxMTU {
		mtu = defaultTunMTU
	}
	ft := &fabricTun{
		conn:   conn,
		mtu:    mtu,
		events: make(chan tun.Event, 4),
		inCh:   make(chan []byte, 256),
		closed: make(chan struct{}),
	}
	ft.events <- tun.EventUp
	go ft.readLoop()
	return ft
}

func (f *fabricTun) readLoop() {
	defer f.Close()
	defer close(f.inCh)
	for {
		frame, err := readFabricFrame(f.conn)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				log.Printf("fabric socket read error: %v", err)
			}
			return
		}
		switch frame.Kind {
		case frameKindDataV4, frameKindDataV6:
			select {
			case f.inCh <- frame.Payload:
			case <-f.closed:
				return
			default:
				// Drop under backpressure rather than stalling control frames.
			}
		case frameKindHeartbeat:
			// Keepalive acknowledged.
		case frameKindControlPeerSync:
			log.Printf("received fabric peer sync control frame (%d bytes)", len(frame.Payload))
		default:
			log.Printf("ignoring unknown fabric frame kind: %d", frame.Kind)
		}
	}
}

func (f *fabricTun) File() *os.File { return nil }

func (f *fabricTun) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	packet, ok := <-f.inCh
	if !ok {
		return 0, os.ErrClosed
	}
	const offset = tun.ReadPacketSpacing
	if len(packets) == 0 || len(packet) > len(slab)-2*offset {
		return 0, tun.ErrTooManySegments
	}
	copy(slab[offset:], packet)
	packets[0] = tun.ReadPacket{Offset: offset, Size: len(packet)}
	return 1, nil
}

func (f *fabricTun) Write(bufs [][]byte, offset int) (int, error) {
	written := 0
	for _, buf := range bufs {
		if offset >= len(buf) {
			continue
		}
		pkt := buf[offset:]
		if len(pkt) == 0 {
			continue
		}
		var kind uint8
		switch pkt[0] >> 4 {
		case 4:
			kind = frameKindDataV4
		case 6:
			kind = frameKindDataV6
		default:
			continue
		}
		err := writeFabricFrame(f.conn, &f.writeMu, FabricFrame{
			Version: fabricProtocolVersion,
			Kind:    kind,
			Payload: pkt,
		})
		if err != nil {
			return written, err
		}
		written++
	}
	return written, nil
}

func (f *fabricTun) MTU() (int, error)        { return f.mtu, nil }
func (f *fabricTun) Name() (string, error)    { return "easytier-fabric0", nil }
func (f *fabricTun) Events() <-chan tun.Event { return f.events }
func (f *fabricTun) BatchSize() int           { return 1 }

func (f *fabricTun) SendPeerSync(payload PeerSyncPayload) error {
	if payload.Peers == nil {
		payload.Peers = []PeerMetadata{}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return writeFabricFrame(f.conn, &f.writeMu, FabricFrame{
		Version: fabricProtocolVersion,
		Kind:    frameKindControlPeerSync,
		Payload: raw,
	})
}

func (f *fabricTun) SendHeartbeat() error {
	return writeFabricFrame(f.conn, &f.writeMu, FabricFrame{
		Version: fabricProtocolVersion,
		Kind:    frameKindHeartbeat,
	})
}

func (f *fabricTun) Close() error {
	var err error
	f.once.Do(func() {
		close(f.closed)
		close(f.events)
		err = f.conn.Close()
	})
	return err
}

func configureProxyEnv(proxyURL string) {
	if proxyURL == "" {
		return
	}
	for _, key := range []string{"ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY"} {
		if os.Getenv(key) == "" {
			_ = os.Setenv(key, proxyURL)
		}
	}
}

func runPeerSyncLoop(ctx context.Context, srv *tsnet.Server, ft *fabricTun, interval time.Duration) {
	lc, err := srv.LocalClient()
	if err != nil {
		log.Printf("peer sync disabled: LocalClient error: %v", err)
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := ft.SendHeartbeat(); err != nil {
				log.Printf("fabric heartbeat error: %v", err)
				return
			}
			st, err := lc.Status(ctx)
			if err != nil {
				log.Printf("tailscale status query failed: %v", err)
				continue
			}
			var peers []PeerMetadata
			for _, ps := range st.Peer {
				if len(ps.TailscaleIPs) == 0 {
					continue
				}
				var tags []string
				if ps.Tags != nil {
					for i := 0; i < ps.Tags.Len(); i++ {
						tags = append(tags, ps.Tags.At(i))
					}
				}
				var user string
				if u, ok := st.User[ps.UserID]; ok {
					user = u.LoginName
				}
				peers = append(peers, PeerMetadata{
					IP:       ps.TailscaleIPs[0].String(),
					Hostname: ps.HostName,
					Tags:     tags,
					User:     user,
				})
			}
			var suffix string
			if st.CurrentTailnet != nil {
				suffix = st.CurrentTailnet.MagicDNSSuffix
			}
			if err := ft.SendPeerSync(PeerSyncPayload{
				Peers:     peers,
				DNSSuffix: suffix,
			}); err != nil {
				log.Printf("fabric peer sync send failed: %v", err)
				return
			}
		}
	}
}

func runFabricConnection(ctx context.Context, conn net.Conn, mtu int, serve func(context.Context, *fabricTun) error) error {
	ft := newFabricTun(conn, mtu)
	defer ft.Close()
	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-ft.closed:
			cancel()
		case <-sessionCtx.Done():
			ft.Close()
		}
	}()

	return serve(sessionCtx, ft)
}

func runFabric(ctx context.Context, socketPath string, mtu int, serve func(context.Context, *fabricTun) error) error {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	for ctx.Err() == nil {
		conn, err := dialer.DialContext(ctx, "unix", socketPath)
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("fabric socket dial failed: %v", err)
			}
		} else if err := runFabricConnection(ctx, conn, mtu, serve); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
	return ctx.Err()
}

func main() {
	socketPath := flag.String("socket", "/run/easytier/fabric.sock", "Path to easytier-fabric Unix domain socket")
	hostname := flag.String("hostname", "easytier-bridge", "Tailscale node hostname")
	stateDir := flag.String("state-dir", "", "tsnet state directory (optional)")
	authKey := flag.String("auth-key", os.Getenv("TS_AUTHKEY"), "Tailscale auth key (or TS_AUTHKEY env)")
	controlURL := flag.String("control-url", os.Getenv("TS_CONTROL_URL"), "Custom control plane URL (e.g. Headscale)")
	proxyURL := flag.String("proxy", os.Getenv("ALL_PROXY"), "SOCKS5/HTTP proxy for DERP/Control (e.g. socks5h://127.0.0.1:1080)")
	mtu := flag.Int("mtu", defaultTunMTU, "L3 fabric MTU")
	syncInterval := flag.Duration("peer-sync-interval", 15*time.Second, "Interval for ControlPeerSync + Heartbeat frames")
	flag.Parse()

	configureProxyEnv(*proxyURL)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Printf("starting easytier-tsnet bridge (hostname=%s, socket=%s)", *hostname, *socketPath)
	if err := runFabric(ctx, *socketPath, *mtu, func(sessionCtx context.Context, ft *fabricTun) error {
		srv := &tsnet.Server{
			Hostname:   *hostname,
			Dir:        *stateDir,
			AuthKey:    *authKey,
			ControlURL: *controlURL,
			Tun:        ft,
		}
		defer srv.Close()
		if _, err := srv.Up(sessionCtx); err != nil {
			if sessionCtx.Err() != nil {
				return nil
			}
			return fmt.Errorf("tsnet.Server.Up failed: %w", err)
		}
		log.Printf("tsnet connected; streaming peer metadata & heartbeats every %s", *syncInterval)
		runPeerSyncLoop(sessionCtx, srv, ft, *syncInterval)
		return nil
	}); err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
	log.Printf("shutting down easytier-tsnet bridge")
}
