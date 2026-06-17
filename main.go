package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"slices"
	"strings"
	"time"
)

func names(cipherSuites []uint16) string {
	names := make([]string, len(cipherSuites))
	for i, c := range cipherSuites {
		names[i] = tls.CipherSuiteName(c)
	}
	return strings.Join(names, ", ")
}

// listen starts a TLS server with the specified cipher suites and minimum TLS version.
// It accepts one connection, reads data, and then closes.
func listen(cipherSuites []uint16, cert tls.Certificate) error {
	config := &tls.Config{
		Certificates: []tls.Certificate{cert},
		CipherSuites: cipherSuites,
	}
	address := "localhost:8433"
	log.Printf("Listen %v\n", names(cipherSuites))

	listener, err := tls.Listen("tcp", address, config)
	if err != nil {
		return fmt.Errorf("failed to start listener: %w", err)
	}
	defer listener.Close()

	conn, err := listener.Accept()
	if err != nil {
		return fmt.Errorf("failed to accept connection: %w", err)
	}
	defer conn.Close()

	tlsConn := conn.(*tls.Conn)
	if err := tlsConn.Handshake(); err != nil {
		return fmt.Errorf("TLS handshake failed: %w", err)
	}

	// Read some data
	buf := make([]byte, 1024)
	_, err = tlsConn.Read(buf)
	if err != nil && err != io.EOF {
		return fmt.Errorf("read error: %w", err)
	}
	// log.Printf("Server read %s\n", buf)

	return nil
}

// connect establishes a TLS connection with the specified cipher suites and minimum TLS version.
// It returns the negotiated cipher suite ID.
func connect(cipherSuites []uint16, minTLSVersion uint16, maxTLSVersion uint16) (uint16, uint16, error) {
	// Setup
	config := &tls.Config{
		CipherSuites:       cipherSuites,
		MinVersion:         minTLSVersion,
		MaxVersion:         maxTLSVersion,
		InsecureSkipVerify: true, // For testing with self-signed certs
	}
	address := "localhost:8433"
	log.Printf("Connect %s-%s %v\n", tls.VersionName(minTLSVersion), tls.VersionName(maxTLSVersion), names(cipherSuites))

	// Connect
	conn, err := tls.Dial("tcp", address, config)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to connect: %w", err)
	}
	defer conn.Close()
	// Send some data
	_, err = conn.Write([]byte("Hello from client"))
	if err != nil {
		return 0, 0, fmt.Errorf("write error: %w", err)
	}

	state := conn.ConnectionState()
	return state.CipherSuite, state.Version, nil
}

func check(srvCerts []uint16, cliCerts []uint16, minTLSVersion uint16, maxTLSVersion uint16, cert tls.Certificate) string {
	// Start server in a goroutine
	serverDone := make(chan error, 1)
	go func() {
		serverDone <- listen(srvCerts, cert)
	}()
	time.Sleep(50 * time.Millisecond)

	// Connect client
	negotiatedCipher, negociatedVersion, err := connect(cliCerts, minTLSVersion, maxTLSVersion)
	if err != nil {
		return fmt.Sprintf("Connect error: %v", err)
	}

	// Wait for server to finish
	if err := <-serverDone; err != nil {
		log.Fatalf("Server error: %v", err)
	}

	return fmt.Sprintf("%s %s", tls.VersionName(negociatedVersion), tls.CipherSuiteName(negotiatedCipher))
}

func main() {
	cert, err := tls.LoadX509KeyPair("server.crt", "server.key")
	if err != nil {
		log.Fatalf("failed to load certificate: %v", err)
		return
	}

	v12 := uint16(tls.VersionTLS12)
	v13 := uint16(tls.VersionTLS13)

	s_base := []uint16{
		tls.TLS_AES_128_GCM_SHA256,                //TLS1.3
		tls.TLS_AES_256_GCM_SHA384,                //TLS1.3
		tls.TLS_CHACHA20_POLY1305_SHA256,          //TLS1.3
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, //TLS1.2
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, //TLS1.2
	}
	s_base_rev := slices.Clone(s_base)
	slices.Reverse(s_base_rev)

	s_mixed := []uint16{
		tls.TLS_CHACHA20_POLY1305_SHA256,          //TLS1.3
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, //TLS1.2
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, //TLS1.2
	}

	s_aes_prefer_256 := []uint16{
		tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_AES_128_GCM_SHA256,
	}
	s_aes_128 := []uint16{
		tls.TLS_AES_128_GCM_SHA256,
	}
	s_aes_256 := []uint16{
		tls.TLS_AES_256_GCM_SHA384,
	}
	s_chacha := []uint16{
		tls.TLS_CHACHA20_POLY1305_SHA256,
	}
	s_ecdhe_prefer_128 := []uint16{
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	}
	s_ecdhe_prefer_256 := []uint16{
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	}
	s_ecdhe_128 := []uint16{
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	}
	s_ecdhe_256 := []uint16{
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	}

	type testCase struct {
		name       string
		srvCerts   []uint16
		cliCerts   []uint16
		minVersion uint16
		maxVersion uint16
		expect     string
	}

	testCases := []testCase{
		// No surprise here
		{"Any cipher", s_base, s_base, v12, v13, "AES_128_GCM_SHA256"},
		// Server ignores thes client preference and uses its hardcoded preference
		// And with TLS 1.3, cipherSuite config is completely ignored, using hardcoded list instead
		{"Any cipher, reverted", s_base_rev, s_base_rev, v12, v13, "AES_128_GCM_SHA256"},
		{"AES, want 256", s_aes_prefer_256, s_aes_256, v12, v13, "AES_128_GCM_SHA256"},
		{"ECDHE, want 256", s_ecdhe_prefer_256, s_ecdhe_256, v12, v13, "AES_128_GCM_SHA256"},
		{"AES, want chacha", s_chacha, s_chacha, v12, v13, "AES_128_GCM_SHA256"},
		{"AES, want incompatible", s_aes_128, s_aes_256, v12, v13, "AES_128_GCM_SHA256"},
		// When forcing TLS1.2, newer ciphers are filtered out, order still doesn't matter
		{"Any cipher, tls1.2", s_base, s_base, v12, v12, "ECDHE_RSA_WITH_AES_128"},
		{"Any cipher, reversed, tls1.2", s_base_rev, s_base_rev, v12, v12, "ECDHE_RSA_WITH_AES_128"},
		{"ECDHE, prefer 256", s_ecdhe_prefer_256, s_ecdhe_prefer_256, v12, v12, "ECDHE_RSA_WITH_AES_128"},
		// But list of cipher is honored
		{"ECDHE, prefer 128", s_ecdhe_prefer_128, s_ecdhe_prefer_128, v12, v12, "ECDHE_RSA_WITH_AES_128"},
		{"ECDHE, want 256", s_ecdhe_prefer_256, s_ecdhe_256, v12, v12, "ECDHE_RSA_WITH_AES_256"},
		// Disjoint cipher list fails the handshake
		{"AES, disjoint wants", s_ecdhe_256, s_ecdhe_128, v12, v12, "handshake failure"},
		// Illegal cipher/version combination fails at handshake time too
		{"AES, tls1.2", s_aes_128, s_aes_128, v12, v12, "handshake failure"},
		// MinTLSVersion doesn't matter, only the effectively negociated version
		{"prefer CHACHA for 1.3", s_mixed, s_mixed, v13, v13, "AES_128_GCM_SHA256"},
		{"prefer CHACHA for 1.2-1.3", s_mixed, s_mixed, v12, v13, "AES_128_GCM_SHA256"},
		{"prefer AES128 for 1.2", s_mixed, s_mixed, v12, v12, "ECDHE_RSA_WITH_AES_128"},
	}

	for _, tc := range testCases {
		log.Printf("====  %s ====", tc.name)
		result := check(tc.srvCerts, tc.cliCerts, tc.minVersion, tc.maxVersion, cert)
		if !strings.Contains(result, tc.expect) {
			log.Printf("FAILED: expected '%s', got '%s'\n\n", tc.expect, result)
		} else {
			log.Printf("OK    : got '%s'\n\n", result)
		}
	}
}
