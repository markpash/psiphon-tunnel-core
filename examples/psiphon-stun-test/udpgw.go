// UDP-over-TCP shim using Psiphon's udpgw (badvpn UDP-gateway) protocol.
//
// The Psiphon clientlib dialer only does TCP. Psiphon servers, however, run a
// udpgw server and transparently intercept TCP port-forwards to a magic
// address (udpgwServerAddress). The udpgw protocol multiplexes UDP datagrams to
// arbitrary destinations over that single TCP stream. So to send UDP through
// the tunnel we dial the magic address with the (TCP-only) Psiphon dialer and
// speak udpgw over it.
//
// This file implements an in-memory udpgw client (udpgwClient) that owns the
// TCP stream and demultiplexes responses by connection ID, plus a UDP "shim"
// (udpgwConn) that satisfies net.Conn so the STUN code can treat it like an
// ordinary UDP socket. The wire format mirrors psiphon/server/udp.go.
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

// udpgwServerAddress is the magic destination that Psiphon servers intercept
// and handle with the udpgw protocol (server default UDPInterceptUdpgwServerAddress).
const udpgwServerAddress = "127.0.0.1:7300"

const (
	udpgwFlagKeepalive = 1 << 0
	udpgwFlagRebind    = 1 << 1
	udpgwFlagDNS       = 1 << 2
	udpgwFlagIPv6      = 1 << 3

	udpgwMaxMessageSize = 23 + 32768
)

// tcpDialFunc dials a TCP connection to addr. The Psiphon tunnel's Dial method
// has this shape.
type tcpDialFunc func(addr string) (net.Conn, error)

// udpgwClient multiplexes UDP connections over a single udpgw TCP stream.
type udpgwClient struct {
	conn    net.Conn
	writeMu sync.Mutex

	mu         sync.Mutex
	nextConnID uint16
	conns      map[uint16]*udpgwConn
}

// newUDPGWClient establishes a udpgw session by dialing the magic udpgw address
// over the provided TCP dialer (e.g. tunnel.Dial) and starting the read pump.
func newUDPGWClient(dial tcpDialFunc) (*udpgwClient, error) {
	conn, err := dial(udpgwServerAddress)
	if err != nil {
		return nil, fmt.Errorf("dial udpgw server %s: %w", udpgwServerAddress, err)
	}
	c := &udpgwClient{
		conn:  conn,
		conns: make(map[uint16]*udpgwConn),
	}
	go c.readLoop()
	return c, nil
}

func (c *udpgwClient) Close() error { return c.conn.Close() }

// DialUDP returns a net.Conn that sends/receives UDP datagrams to remoteAddr
// (host:port) through the udpgw tunnel. The host is resolved locally to an IP;
// the datagrams themselves egress from the Psiphon server.
func (c *udpgwClient) DialUDP(remoteAddr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return nil, fmt.Errorf("split %q: %w", remoteAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("resolve %q: %w", host, err)
	}
	// Prefer IPv4 to keep the udpgw preamble compact; fall back to the first IP.
	ip := ips[0]
	for _, cand := range ips {
		if cand.To4() != nil {
			ip = cand
			break
		}
	}

	uc := &udpgwConn{
		client:   c,
		ip:       ip,
		port:     uint16(port),
		incoming: make(chan []byte, 16),
		closed:   make(chan struct{}),
	}
	c.mu.Lock()
	c.nextConnID++
	uc.connID = c.nextConnID
	c.conns[uc.connID] = uc
	c.mu.Unlock()
	return uc, nil
}

func (c *udpgwClient) removeConn(connID uint16) {
	c.mu.Lock()
	delete(c.conns, connID)
	c.mu.Unlock()
}

// writePacket frames payload as a udpgw message and writes it to the stream.
func (c *udpgwClient) writePacket(connID uint16, ip net.IP, port uint16, payload []byte) error {
	var (
		addr      []byte
		preamble  int
		flags     uint8
	)
	if ip4 := ip.To4(); ip4 != nil {
		addr, preamble = ip4, 11 // 2 size + 1 flags + 2 connID + 4 IP + 2 port
	} else {
		addr, preamble = ip.To16(), 23
		flags |= udpgwFlagIPv6
	}
	if port == 53 {
		flags |= udpgwFlagDNS
	}

	msg := make([]byte, preamble+len(payload))
	binary.LittleEndian.PutUint16(msg[0:2], uint16(preamble-2)+uint16(len(payload)))
	msg[2] = flags
	binary.LittleEndian.PutUint16(msg[3:5], connID)
	copy(msg[5:5+len(addr)], addr)
	binary.BigEndian.PutUint16(msg[5+len(addr):7+len(addr)], port)
	copy(msg[preamble:], payload)

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_, err := c.conn.Write(msg)
	return err
}

// readLoop reads udpgw messages and dispatches each payload to its connection.
func (c *udpgwClient) readLoop() {
	buf := make([]byte, udpgwMaxMessageSize)
	for {
		connID, payload, keepalive, err := readUdpgwMessage(c.conn, buf)
		if err != nil {
			c.closeAll()
			return
		}
		if keepalive {
			continue
		}
		c.mu.Lock()
		uc := c.conns[connID]
		c.mu.Unlock()
		if uc == nil {
			continue
		}
		pkt := make([]byte, len(payload))
		copy(pkt, payload)
		select {
		case uc.incoming <- pkt:
		case <-uc.closed:
		default: // receive buffer full; drop
		}
	}
}

func (c *udpgwClient) closeAll() {
	c.mu.Lock()
	conns := c.conns
	c.conns = make(map[uint16]*udpgwConn)
	c.mu.Unlock()
	for _, uc := range conns {
		uc.shutdown()
	}
}

// readUdpgwMessage reads one udpgw message into buf and returns the connection
// ID and payload slice (aliasing buf). keepalive is true for keep-alive
// messages, which carry no payload.
func readUdpgwMessage(r io.Reader, buf []byte) (connID uint16, payload []byte, keepalive bool, err error) {
	if _, err = io.ReadFull(r, buf[0:2]); err != nil {
		return 0, nil, false, err
	}
	size := binary.LittleEndian.Uint16(buf[0:2])
	if size < 3 || int(size) > len(buf)-2 {
		return 0, nil, false, fmt.Errorf("invalid udpgw message size %d", size)
	}
	if _, err = io.ReadFull(r, buf[2:2+size]); err != nil {
		return 0, nil, false, err
	}
	flags := buf[2]
	connID = binary.LittleEndian.Uint16(buf[3:5])
	if flags&udpgwFlagKeepalive != 0 {
		return connID, nil, true, nil
	}

	var packetStart int
	if flags&udpgwFlagIPv6 != 0 {
		if size < 21 {
			return 0, nil, false, fmt.Errorf("invalid udpgw ipv6 message size %d", size)
		}
		packetStart = 23
	} else {
		if size < 9 {
			return 0, nil, false, fmt.Errorf("invalid udpgw ipv4 message size %d", size)
		}
		packetStart = 11
	}
	// Total message occupies buf[0 : 2+size]; payload is the tail.
	return connID, buf[packetStart : 2+int(size)], false, nil
}

// udpgwConn is a UDP "socket" multiplexed over the udpgw stream. It implements
// net.Conn so STUN (or any datagram client) can use it directly.
type udpgwConn struct {
	client *udpgwClient
	connID uint16
	ip     net.IP
	port   uint16

	incoming  chan []byte
	closed    chan struct{}
	closeOnce sync.Once

	mu           sync.Mutex
	readDeadline time.Time
}

func (u *udpgwConn) Write(b []byte) (int, error) {
	if err := u.client.writePacket(u.connID, u.ip, u.port, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (u *udpgwConn) Read(b []byte) (int, error) {
	u.mu.Lock()
	dl := u.readDeadline
	u.mu.Unlock()

	var timeout <-chan time.Time
	if !dl.IsZero() {
		t := time.NewTimer(time.Until(dl))
		defer t.Stop()
		timeout = t.C
	}

	select {
	case pkt := <-u.incoming:
		return copy(b, pkt), nil // datagram semantics: excess bytes discarded
	case <-timeout:
		return 0, os.ErrDeadlineExceeded
	case <-u.closed:
		return 0, io.EOF
	}
}

func (u *udpgwConn) shutdown() {
	u.closeOnce.Do(func() { close(u.closed) })
}

func (u *udpgwConn) Close() error {
	u.shutdown()
	u.client.removeConn(u.connID)
	return nil
}

func (u *udpgwConn) LocalAddr() net.Addr  { return &net.UDPAddr{} }
func (u *udpgwConn) RemoteAddr() net.Addr { return &net.UDPAddr{IP: u.ip, Port: int(u.port)} }

func (u *udpgwConn) SetDeadline(t time.Time) error      { return u.SetReadDeadline(t) }
func (u *udpgwConn) SetWriteDeadline(t time.Time) error { return nil }
func (u *udpgwConn) SetReadDeadline(t time.Time) error {
	u.mu.Lock()
	u.readDeadline = t
	u.mu.Unlock()
	return nil
}
