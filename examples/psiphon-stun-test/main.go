// Command psiphon-stun-test runs a minimal STUN Binding Request over both TCP
// and UDP, first directly from the local machine and then through a Psiphon
// tunnel, and prints a short summary of the reflexive (public) address seen on
// each path.
//
// TCP goes through the dialer directly. Psiphon's dialer is TCP-only, so UDP is
// carried over the dialer using Psiphon's udpgw protocol (see udpgw.go).
//
// NOTE: many public STUN servers only speak UDP; a TCP connection to those just
// times out. stunServerAddr below is a STUN server that accepts both TCP and UDP.
//
// Usage:
//
//	go run ./examples/psiphon-stun-test
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/ClientLibrary/clientlib"
)

// stunServerAddr is queried over both TCP and UDP, so it must be a server that
// accepts both (many public STUN servers are UDP-only).
const stunServerAddr = "stun.voipgate.com:3478"

// stunExchangeTimeout bounds each dial + STUN request/response.
const stunExchangeTimeout = 15 * time.Second

// queryResult holds the outcome of one STUN query.
type queryResult struct {
	addr netip.AddrPort
	err  error
}

func (r queryResult) String() string {
	if r.err != nil {
		return "FAILED: " + r.err.Error()
	}
	return r.addr.String()
}

func main() {
	directTCP, directUDP := runDirect()
	psiphonTCP, psiphonUDP := runPsiphon()

	fmt.Println("\n──────────────────────── Summary ────────────────────────")
	fmt.Printf("STUN server      : %s\n", stunServerAddr)
	fmt.Printf("Direct      TCP  : %s\n", directTCP)
	fmt.Printf("Direct      UDP  : %s\n", directUDP)
	fmt.Printf("Via Psiphon TCP  : %s\n", psiphonTCP)
	fmt.Printf("Via Psiphon UDP  : %s\n", psiphonUDP)

	// Sanity check: if both a direct and a tunneled query succeeded, the
	// Psiphon egress IP should differ from the local public IP.
	if directTCP.err == nil && psiphonTCP.err == nil {
		if directTCP.addr.Addr() != psiphonTCP.addr.Addr() {
			fmt.Println("Result           : OK — Psiphon egress IP differs from local public IP; traffic was tunneled.")
		} else {
			fmt.Println("Result           : reflexive IPs match — Psiphon may have egressed via the local network.")
		}
	}

	results := []queryResult{directTCP, directUDP, psiphonTCP, psiphonUDP}
	for _, r := range results {
		if r.err != nil {
			os.Exit(1)
		}
	}
}

// runDirect dials the STUN server straight from the local machine, over TCP and UDP.
func runDirect() (tcp, udp queryResult) {
	fmt.Println("== Direct (local machine) ==")

	// TCP
	fmt.Printf("[direct/tcp] dialing %s...\n", stunServerAddr)
	if conn, err := (&net.Dialer{Timeout: stunExchangeTimeout}).Dial("tcp", stunServerAddr); err != nil {
		tcp.err = fmt.Errorf("dial: %w", err)
	} else {
		tcp.addr, tcp.err = stunQueryStream(conn, stunExchangeTimeout)
		conn.Close()
	}
	report("direct/tcp", tcp)

	// UDP
	fmt.Printf("[direct/udp] dialing %s...\n", stunServerAddr)
	if conn, err := (&net.Dialer{Timeout: stunExchangeTimeout}).Dial("udp", stunServerAddr); err != nil {
		udp.err = fmt.Errorf("dial: %w", err)
	} else {
		udp.addr, udp.err = stunQueryDatagram(conn, stunExchangeTimeout)
		conn.Close()
	}
	report("direct/udp", udp)
	return tcp, udp
}

// runPsiphon establishes a Psiphon tunnel and runs the STUN query over it via
// TCP (raw dialer) and UDP (udpgw shim on top of the dialer).
func runPsiphon() (tcp, udp queryResult) {
	fmt.Println("\n== Via Psiphon ==")

	tunnel, cleanup, err := startTunnel()
	if err != nil {
		tcp.err, udp.err = err, err
		fmt.Printf("[psiphon] %v\n", err)
		return tcp, udp
	}
	defer cleanup()

	// TCP: use the Psiphon dialer directly.
	fmt.Printf("[psiphon/tcp] dialing %s through the tunnel...\n", stunServerAddr)
	if conn, err := tunnel.Dial(stunServerAddr); err != nil {
		tcp.err = fmt.Errorf("dial: %w", err)
	} else {
		tcp.addr, tcp.err = stunQueryStream(conn, stunExchangeTimeout)
		conn.Close()
	}
	report("psiphon/tcp", tcp)

	// UDP: carry datagrams over the TCP dialer using the udpgw shim.
	fmt.Printf("[psiphon/udp] opening udpgw session (%s) through the tunnel...\n", udpgwServerAddress)
	if gw, err := newUDPGWClient(tunnel.Dial); err != nil {
		udp.err = err
	} else {
		defer gw.Close()
		if conn, err := gw.DialUDP(stunServerAddr); err != nil {
			udp.err = fmt.Errorf("udp dial: %w", err)
		} else {
			udp.addr, udp.err = stunQueryDatagram(conn, stunExchangeTimeout)
			conn.Close()
		}
	}
	report("psiphon/udp", udp)
	return tcp, udp
}

// startTunnel brings up a Psiphon tunnel and returns it plus a cleanup func.
func startTunnel() (*clientlib.PsiphonTunnel, func(), error) {
	dataDir, err := os.MkdirTemp("", "psiphon-stun-test-")
	if err != nil {
		return nil, nil, fmt.Errorf("create data dir: %w", err)
	}

	// Psiphon network configuration. Fill in with values from a real Psiphon
	// config (e.g. a downloaded client config) so the client can bootstrap
	// against the Psiphon network. The placeholders below will not connect.
	cfg := map[string]any{
		"PropagationChannelId":               "<YOUR_PROPAGATION_CHANNEL_ID>",
		"SponsorId":                          "<YOUR_SPONSOR_ID>",
		"RemoteServerListUrl":                "<YOUR_REMOTE_SERVER_LIST_URL>",
		"RemoteServerListSignaturePublicKey": "<YOUR_REMOTE_SERVER_LIST_SIGNATURE_PUBLIC_KEY>",
		"RemoteServerListDownloadFilename":   "remote_server_list",
		"DisableLocalHTTPProxy":              true,
		"DisableLocalSocksProxy":             true,
	}
	configJSON, err := json.Marshal(cfg)
	if err != nil {
		os.RemoveAll(dataDir)
		return nil, nil, fmt.Errorf("marshal config: %w", err)
	}

	clientPlatform := "psiphon-stun-test"
	networkID := "psiphon-stun-test"
	establishTimeout := 120
	params := clientlib.Parameters{
		DataRootDirectory:             &dataDir,
		ClientPlatform:                &clientPlatform,
		NetworkID:                     &networkID,
		EstablishTunnelTimeoutSeconds: &establishTimeout,
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(establishTimeout+30)*time.Second)

	fmt.Println("[psiphon] establishing tunnel...")
	start := time.Now()
	tunnel, err := clientlib.StartTunnel(ctx, configJSON, "", params, nil, nil)
	if err != nil {
		cancel()
		os.RemoveAll(dataDir)
		return nil, nil, fmt.Errorf("StartTunnel: %w", err)
	}
	fmt.Printf("[psiphon] tunnel established in %s.\n", time.Since(start).Round(time.Millisecond))

	cleanup := func() {
		tunnel.Stop()
		cancel()
		os.RemoveAll(dataDir)
	}
	return tunnel, cleanup, nil
}

func report(tag string, r queryResult) {
	if r.err != nil {
		fmt.Printf("[%s] FAILED: %v\n", tag, r.err)
	} else {
		fmt.Printf("[%s] reflexive address: %s\n", tag, r.addr)
	}
}
