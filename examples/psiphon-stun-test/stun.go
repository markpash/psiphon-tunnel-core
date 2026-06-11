// Minimal STUN (RFC 5389) client, just enough to send a Binding Request and
// parse the reflexive transport address out of the Binding Success Response.
//
// It works over both stream (TCP) and datagram (UDP) connections, and operates
// on any net.Conn, so the same code serves a direct dial, the Psiphon TCP
// dialer, and the udpgw-backed UDP shim.
package main

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
)

const (
	stunMagicCookie = 0x2112A442

	stunBindingRequest      = 0x0001
	stunBindingSuccessResp  = 0x0101
	attrMappedAddress       = 0x0001
	attrXorMappedAddress    = 0x0020
	attrXorMappedAddressAlt = 0x8020 // some servers use the pre-standard type
	stunHeaderLen           = 20
	stunFamilyIPv4          = 0x01
	stunFamilyIPv6          = 0x02
)

// buildBindingRequest returns a 20-byte Binding Request (empty body) and its
// transaction ID.
func buildBindingRequest() ([]byte, [12]byte, error) {
	var txID [12]byte
	if _, err := rand.Read(txID[:]); err != nil {
		return nil, txID, fmt.Errorf("generate transaction id: %w", err)
	}
	req := make([]byte, stunHeaderLen)
	binary.BigEndian.PutUint16(req[0:2], stunBindingRequest)
	binary.BigEndian.PutUint16(req[2:4], 0) // message length (no attributes)
	binary.BigEndian.PutUint32(req[4:8], stunMagicCookie)
	copy(req[8:20], txID[:])
	return req, txID, nil
}

// stunQueryStream runs a STUN exchange over a stream (TCP) connection. The
// message length in the header frames the response on the byte stream.
func stunQueryStream(conn net.Conn, timeout time.Duration) (netip.AddrPort, error) {
	_ = conn.SetDeadline(time.Now().Add(timeout))

	req, txID, err := buildBindingRequest()
	if err != nil {
		return netip.AddrPort{}, err
	}
	if _, err := conn.Write(req); err != nil {
		return netip.AddrPort{}, fmt.Errorf("write request: %w", err)
	}

	hdr := make([]byte, stunHeaderLen)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return netip.AddrPort{}, fmt.Errorf("read response header: %w", err)
	}
	bodyLen := binary.BigEndian.Uint16(hdr[2:4])
	msg := make([]byte, stunHeaderLen+int(bodyLen))
	copy(msg, hdr)
	if _, err := io.ReadFull(conn, msg[stunHeaderLen:]); err != nil {
		return netip.AddrPort{}, fmt.Errorf("read response body: %w", err)
	}
	return parseStunMessage(msg, txID)
}

// stunQueryDatagram runs a STUN exchange over a datagram (UDP) connection,
// where a single Read returns the whole response message.
func stunQueryDatagram(conn net.Conn, timeout time.Duration) (netip.AddrPort, error) {
	_ = conn.SetDeadline(time.Now().Add(timeout))

	req, txID, err := buildBindingRequest()
	if err != nil {
		return netip.AddrPort{}, err
	}
	if _, err := conn.Write(req); err != nil {
		return netip.AddrPort{}, fmt.Errorf("write request: %w", err)
	}

	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("read response: %w", err)
	}
	return parseStunMessage(buf[:n], txID)
}

// parseStunMessage parses a complete STUN message (header + body) and returns
// the reflexive transport address from the (XOR-)MAPPED-ADDRESS attribute.
func parseStunMessage(msg []byte, txID [12]byte) (netip.AddrPort, error) {
	if len(msg) < stunHeaderLen {
		return netip.AddrPort{}, fmt.Errorf("short STUN message (%d bytes)", len(msg))
	}
	msgType := binary.BigEndian.Uint16(msg[0:2])
	bodyLen := int(binary.BigEndian.Uint16(msg[2:4]))
	if binary.BigEndian.Uint32(msg[4:8]) != stunMagicCookie {
		return netip.AddrPort{}, fmt.Errorf("bad magic cookie in response")
	}
	if msgType != stunBindingSuccessResp {
		return netip.AddrPort{}, fmt.Errorf("unexpected STUN message type 0x%04x (wanted success response 0x%04x)", msgType, stunBindingSuccessResp)
	}
	if stunHeaderLen+bodyLen > len(msg) {
		bodyLen = len(msg) - stunHeaderLen
	}
	body := msg[stunHeaderLen : stunHeaderLen+bodyLen]

	var mapped netip.AddrPort
	var haveMapped bool
	for off := 0; off+4 <= len(body); {
		attrType := binary.BigEndian.Uint16(body[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		val := body[off+4:]
		if attrLen > len(val) {
			break
		}
		val = val[:attrLen]

		switch attrType {
		case attrXorMappedAddress, attrXorMappedAddressAlt:
			if ap, err := parseXorMappedAddress(val, txID); err == nil {
				return ap, nil // XOR form is preferred; return immediately
			}
		case attrMappedAddress:
			if ap, err := parseMappedAddress(val); err == nil {
				mapped, haveMapped = ap, true
			}
		}

		off += 4 + (attrLen+3)&^3 // attributes are padded to 4-byte boundaries
	}

	if haveMapped {
		return mapped, nil
	}
	return netip.AddrPort{}, fmt.Errorf("no MAPPED-ADDRESS attribute in response")
}

// parseXorMappedAddress decodes an XOR-MAPPED-ADDRESS attribute value.
func parseXorMappedAddress(val []byte, txID [12]byte) (netip.AddrPort, error) {
	if len(val) < 4 {
		return netip.AddrPort{}, fmt.Errorf("short xor-mapped-address")
	}
	family := val[1]
	port := binary.BigEndian.Uint16(val[2:4]) ^ uint16(stunMagicCookie>>16)

	switch family {
	case stunFamilyIPv4:
		if len(val) < 8 {
			return netip.AddrPort{}, fmt.Errorf("short xor ipv4")
		}
		var cookie [4]byte
		binary.BigEndian.PutUint32(cookie[:], stunMagicCookie)
		var ip [4]byte
		for i := 0; i < 4; i++ {
			ip[i] = val[4+i] ^ cookie[i]
		}
		return netip.AddrPortFrom(netip.AddrFrom4(ip), port), nil
	case stunFamilyIPv6:
		if len(val) < 20 {
			return netip.AddrPort{}, fmt.Errorf("short xor ipv6")
		}
		var key [16]byte
		binary.BigEndian.PutUint32(key[0:4], stunMagicCookie)
		copy(key[4:16], txID[:])
		var ip [16]byte
		for i := 0; i < 16; i++ {
			ip[i] = val[4+i] ^ key[i]
		}
		return netip.AddrPortFrom(netip.AddrFrom16(ip), port), nil
	default:
		return netip.AddrPort{}, fmt.Errorf("unknown address family 0x%02x", family)
	}
}

// parseMappedAddress decodes a plain MAPPED-ADDRESS attribute value.
func parseMappedAddress(val []byte) (netip.AddrPort, error) {
	if len(val) < 4 {
		return netip.AddrPort{}, fmt.Errorf("short mapped-address")
	}
	family := val[1]
	port := binary.BigEndian.Uint16(val[2:4])
	switch family {
	case stunFamilyIPv4:
		if len(val) < 8 {
			return netip.AddrPort{}, fmt.Errorf("short ipv4")
		}
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(val[4:8])), port), nil
	case stunFamilyIPv6:
		if len(val) < 20 {
			return netip.AddrPort{}, fmt.Errorf("short ipv6")
		}
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(val[4:20])), port), nil
	default:
		return netip.AddrPort{}, fmt.Errorf("unknown address family 0x%02x", family)
	}
}
