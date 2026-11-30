// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"
)

// PROXY protocol v2 (point 19): a connection from a trusted proxy must start with a v2 header, and its source address
// becomes the connection's remote address; from any other peer no header is read and the peer address stands. A
// trusted proxy's connection without a valid header is closed: a missing header never falls back to the proxy's own
// address, which would put every requester behind one counter.

var proxySig = []byte("\r\n\r\n\x00\r\nQUIT\n")

type proxyListener struct {
	net.Listener
	trusted []netip.Prefix
}

type proxyConn struct {
	net.Conn
	remote net.Addr
}

func (c *proxyConn) RemoteAddr() net.Addr { return c.remote }

// ProxyListener wraps ln so connections from trusted carry their PROXY v2 source address.
func ProxyListener(ln net.Listener, trusted []netip.Prefix) net.Listener {
	return &proxyListener{Listener: ln, trusted: trusted}
}

func (l *proxyListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		peer, err := netip.ParseAddrPort(c.RemoteAddr().String())
		if err != nil || !(ClientSource{Proxies: l.trusted}).trusted(peer.Addr()) {
			return c, nil
		}
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		src, err := readProxyV2(c)
		c.SetReadDeadline(time.Time{})
		if err != nil {
			c.Close()
			continue
		}
		if src == nil { // LOCAL command: the proxy's own health check
			return c, nil
		}
		return &proxyConn{Conn: c, remote: src}, nil
	}
}

// readProxyV2 reads one v2 header; nil address for the LOCAL command.
func readProxyV2(r io.Reader) (net.Addr, error) {
	head := make([]byte, 16)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	if !bytes.Equal(head[:12], proxySig) || head[12]>>4 != 2 {
		return nil, errors.New("not a PROXY v2 header")
	}
	body := make([]byte, binary.BigEndian.Uint16(head[14:16]))
	if len(body) > 512 {
		return nil, errors.New("a PROXY header too long")
	}
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	switch head[12] & 0x0f {
	case 0: // LOCAL
		return nil, nil
	case 1: // PROXY
	default:
		return nil, errors.New("an unknown PROXY command")
	}
	switch head[13] {
	case 0x11: // TCP over IPv4
		if len(body) < 12 {
			return nil, errors.New("a short IPv4 PROXY header")
		}
		return &net.TCPAddr{IP: net.IP(body[0:4]), Port: int(binary.BigEndian.Uint16(body[8:10]))}, nil
	case 0x21: // TCP over IPv6
		if len(body) < 36 {
			return nil, errors.New("a short IPv6 PROXY header")
		}
		return &net.TCPAddr{IP: net.IP(body[0:16]), Port: int(binary.BigEndian.Uint16(body[32:34]))}, nil
	}
	return nil, errors.New("a PROXY address family other than TCP over IPv4 or IPv6")
}
