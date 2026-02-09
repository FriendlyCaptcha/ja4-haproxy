// utls-client makes a TLS request with hardcoded ClientHello params.
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	tls "github.com/refraction-networking/utls"
)

func main() {
	// Parse arguments: utls-client [--alpn <value>]... [--path <path>] host:port
	var alpns []string
	var host string
	var path string = "/"
	args := os.Args[1:]

	for i := 0; i < len(args); i++ {
		if args[i] == "--alpn" && i+1 < len(args) {
			alpns = append(alpns, args[i+1])
			i++
		} else if args[i] == "--path" && i+1 < len(args) {
			path = args[i+1]
			i++
		} else if strings.HasPrefix(args[i], "-") {
			fmt.Fprintf(os.Stderr, "unknown flag: %s\n", args[i])
			os.Exit(1)
		} else {
			if host != "" {
				fmt.Fprintf(os.Stderr, "multiple hosts specified: %s and %s\n", host, args[i])
				os.Exit(1)
			}
			host = args[i]
		}
	}

	if host == "" {
		fmt.Fprintln(os.Stderr, "usage: utls-client [--alpn <value>]... [--path <path>] host:port")
		os.Exit(1)
	}

	serverName, _, err := net.SplitHostPort(host)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid host: %v\n", err)
		os.Exit(1)
	}
	var protocols []string
	if len(alpns) == 0 {
		protocols = []string{"http/1.1"}
	} else {
		for _, a := range alpns {
			protocols = append(protocols, parseALPN(a))
		}
	}

	spec := buildDefaultSpec(serverName, protocols)

	// JA4_b hash:
	// Note: JA4 sorts ciphers/extensions, so these are in sorted order (not spec order).
	// $ echo -n "1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9" | sha256sum | cut -c1-12
	// 5e2a75874763

	// JA4_c hash:
	// $ echo -n "000a,000b,000d,0017,0023,002b,002d,0033_0403,0503,0603,0804,0805,0806" | sha256sum | cut -c1-12
	// 85e171cb3e44

	// Expected JA4: t13d1110h1_5e2a75874763_85e171cb3e44

	tcpConn, err := net.DialTimeout("tcp", host, 10*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dial: %v\n", err)
		os.Exit(1)
	}
	defer tcpConn.Close()

	tlsConn := tls.UClient(tcpConn, &tls.Config{ServerName: serverName, InsecureSkipVerify: true}, tls.HelloCustom)
	if err := tlsConn.ApplyPreset(spec); err != nil {
		fmt.Fprintf(os.Stderr, "apply: %v\n", err)
		os.Exit(1)
	}
	if err := tlsConn.Handshake(); err != nil {
		fmt.Fprintf(os.Stderr, "handshake: %v\n", err)
		os.Exit(1)
	}
	defer tlsConn.Close()

	fmt.Fprintf(tlsConn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, serverName)

	reader := bufio.NewReader(tlsConn)
	for {
		line, err := reader.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	body, err := io.ReadAll(reader)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read body: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(strings.TrimSpace(string(body)))
}

// parseALPN converts "0xab" -> raw bytes, else returns string as-is.
func parseALPN(s string) string {
	if strings.HasPrefix(s, "0x") {
		b, err := hex.DecodeString(s[2:])
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid hex ALPN: %s\n", s)
			os.Exit(1)
		}
		return string(b)
	}
	return s
}

// buildDefaultSpec returns a fixed-fingerprint spec for deterministic JA4 testing.
func buildDefaultSpec(serverName string, protocols []string) *tls.ClientHelloSpec {
	return &tls.ClientHelloSpec{
		TLSVersMin:         tls.VersionTLS12,
		TLSVersMax:         tls.VersionTLS13,
		CipherSuites:       []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014},
		CompressionMethods: []uint8{0},
		Extensions: []tls.TLSExtension{
			&tls.SNIExtension{ServerName: serverName},                                       // 0000 (excluded from JA4_c)
			&tls.SupportedCurvesExtension{Curves: []tls.CurveID{tls.X25519, tls.CurveP256}}, // 000a
			&tls.SupportedPointsExtension{SupportedPoints: []uint8{0}},                      // 000b
			&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{ // 000d
				0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806,
			}},
			&tls.ALPNExtension{AlpnProtocols: protocols},                           // 0010 (excluded from JA4_c)
			&tls.ExtendedMasterSecretExtension{},                                   // 0017
			&tls.SessionTicketExtension{},                                          // 0023
			&tls.SupportedVersionsExtension{Versions: []uint16{0x0304, 0x0303}},    // 002b
			&tls.PSKKeyExchangeModesExtension{Modes: []uint8{tls.PskModeDHE}},      // 002d
			&tls.KeyShareExtension{KeyShares: []tls.KeyShare{{Group: tls.X25519}}}, // 0033
		},
	}
}
