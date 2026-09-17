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

func curveNames(curves []tls.CurveID) string {
	names := make([]string, len(curves))
	for i, g := range curves {
		names[i] = g.String()
	}
	return strings.Join(names, ", ")
}

// listen starts a TLS server with the specified cipher suites, key exchange curves
// and minimum TLS version.
// It accepts one connection, reads data, and then closes.
func listen(cipherSuites []uint16, curves []tls.CurveID, cert tls.Certificate) error {
	config := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		CipherSuites:     cipherSuites,
		CurvePreferences: curves,
	}
	address := "localhost:8433"
	log.Printf("Listen ciph=[%v] curve=[%v]\n", names(cipherSuites), curveNames(curves))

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

// connect establishes a TLS connection with the specified cipher suites, key exchange
// curves and minimum TLS version.
// It returns the negotiated cipher suite ID, TLS version and key exchange curve.
func connect(cipherSuites []uint16, curves []tls.CurveID, minTLSVersion uint16, maxTLSVersion uint16) (uint16, uint16, tls.CurveID, error) {
	// Setup
	config := &tls.Config{
		CipherSuites:       cipherSuites,
		CurvePreferences:   curves,
		MinVersion:         minTLSVersion,
		MaxVersion:         maxTLSVersion,
		InsecureSkipVerify: true, // For testing with self-signed certs
	}
	address := "localhost:8433"
	log.Printf("Connect ver=[%s-%s] ciph=[%v] curve=[%v]\n", tls.VersionName(minTLSVersion), tls.VersionName(maxTLSVersion), names(cipherSuites), curveNames(curves))

	// Connect
	conn, err := tls.Dial("tcp", address, config)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("failed to connect: %w", err)
	}
	defer conn.Close()
	// Send some data
	_, err = conn.Write([]byte("Hello from client"))
	if err != nil {
		return 0, 0, 0, fmt.Errorf("write error: %w", err)
	}

	state := conn.ConnectionState()
	return state.CipherSuite, state.Version, state.CurveID, nil
}

func check(srvCerts []uint16, cliCerts []uint16, curves []tls.CurveID, minTLSVersion uint16, maxTLSVersion uint16, cert tls.Certificate) (uint16, string, tls.CurveID, string) {
	// Start server in a goroutine
	serverDone := make(chan error, 1)
	go func() {
		serverDone <- listen(srvCerts, curves, cert)
	}()
	time.Sleep(50 * time.Millisecond)

	// Connect client
	negotiatedCipher, negociatedVersion, negociatedcurve, err := connect(cliCerts, curves, minTLSVersion, maxTLSVersion)
	if err != nil {
		return 0, "", 0, fmt.Sprintf("Connect error: %s", err)
	}

	// Wait for server to finish
	if err := <-serverDone; err != nil {
		log.Fatalf("Server error: %v", err)
	}

	return negociatedVersion, tls.CipherSuiteName(negotiatedCipher), negociatedcurve, ""
}

func main() {
	cert, err := tls.LoadX509KeyPair("server.crt", "server.key")
	if err != nil {
		log.Fatalf("failed to load certificate: %v", err)
		return
	}

	v10 := uint16(tls.VersionTLS10)
	v11 := uint16(tls.VersionTLS11)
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

	c_all := []tls.CurveID{
		tls.X25519MLKEM768,
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
	}
	x25mlkem := tls.X25519MLKEM768
	x25 := tls.X25519
	p256 := tls.CurveP256
	p384 := tls.CurveP384

	type testCase struct {
		name       string
		srvCerts   []uint16
		cliCerts   []uint16
		curves     []tls.CurveID
		minVersion uint16
		maxVersion uint16
		expectErr  string
		expectVer  uint16
		expectCiph string
		expectGrp  tls.CurveID
	}

	testCases := []testCase{
		// No surprise here
		{"Any cipher", s_base, s_base, c_all, v12, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
		// Server ignores thes client preference and uses its hardcoded preference
		// And with TLS 1.3, cipherSuite config is completely ignored, using hardcoded list instead
		{"Any cipher, reverted", s_base_rev, s_base_rev, c_all, v12, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
		{"AES, want 256", s_aes_prefer_256, s_aes_256, c_all, v12, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
		{"ECDHE, want 256", s_ecdhe_prefer_256, s_ecdhe_256, c_all, v12, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
		{"AES, want chacha", s_chacha, s_chacha, c_all, v12, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
		{"AES, want incompatible", s_aes_128, s_aes_256, c_all, v12, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
		// When forcing TLS1.2, newer ciphers are filtered out, order still doesn't matter
		{"Any cipher, tls1.2", s_base, s_base, c_all, v12, v12, "", v12, "ECDHE_RSA_WITH_AES_128", x25mlkem},
		{"Any cipher, reversed, tls1.2", s_base_rev, s_base_rev, c_all, v12, v12, "", v12, "ECDHE_RSA_WITH_AES_128", x25},
		{"ECDHE, prefer 256", s_ecdhe_prefer_256, s_ecdhe_prefer_256, c_all, v12, v12, "", v12, "ECDHE_RSA_WITH_AES_128", x25},
		// But list of cipher is honored
		{"ECDHE, prefer 128", s_ecdhe_prefer_128, s_ecdhe_prefer_128, c_all, v12, v12, "", v12, "ECDHE_RSA_WITH_AES_128", x25},
		{"ECDHE, want 256", s_ecdhe_prefer_256, s_ecdhe_256, c_all, v12, v12, "", v12, "ECDHE_RSA_WITH_AES_256", x25},
		// Disjoint cipher list fails the handshake
		{"AES, disjoint wants", s_ecdhe_256, s_ecdhe_128, c_all, v12, v12, "handshake failure", 0, "", 0},
		// Illegal cipher/version combination fails at handshake time too
		{"AES, tls1.2", s_aes_128, s_aes_128, c_all, v12, v12, "handshake failure", 0, "", 0},
		// MinTLSVersion doesn't matter, only the effectively negociated version
		{"prefer CHACHA for 1.3", s_mixed, s_mixed, c_all, v13, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
		{"prefer CHACHA for 1.2-1.3", s_mixed, s_mixed, c_all, v12, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
		{"prefer AES128 for 1.2", s_mixed, s_mixed, c_all, v12, v12, "", v12, "ECDHE_RSA_WITH_AES_128", x25},
	}

	for _, tc := range testCases {
		log.Printf("====  %s ====", tc.name)
		resVer, resCiph, resGrp, err := check(tc.srvCerts, tc.cliCerts, tc.curves, tc.minVersion, tc.maxVersion, cert)
		if !strings.Contains(err, tc.expectErr) {
			log.Printf("FAILED: expected err '%s', got '%s'\n\n", tc.expectErr, err)
		} else if resVer != tc.expectVer {
			log.Printf("FAILED: expected ver '%s', got '%s'\n\n", tc.expectVer, resVer)
		} else if !strings.Contains(resCiph, tc.expectCiph) {
			log.Printf("FAILED: expected cipher '%s', got '%s'\n\n", tc.expectCiph, resCiph)
		} else if resGrp != tc.expectGrp {
			log.Printf("FAILED: expected curve '%s', got '%s'\n\n", tc.expectGrp, resGrp)
		} else if tc.expectErr != "" {
			log.Printf("OK    : got err=%s\n\n", err)
		} else {
			log.Printf("OK    : got ver=%s ciph=%s cur=%d\n\n", tls.VersionName(resVer), resCiph, resGrp)
		}
	}

	for _, ver := range []uint16{v10, v11, v12, v13} {
		for _, curve := range []tls.CurveID{x25, x25mlkem, p256, p384} {
			_, _, _, err := check(s_base, s_base, []tls.CurveID{curve}, ver, ver, cert)
			if err == "" {
				log.Printf("Protocol %s %s\tOKn", tls.VersionName(ver), tls.CurveID(curve))
			} else {
				log.Printf("Protocol %s %s\t %s\n", tls.VersionName(ver), tls.CurveID(curve), err)
			}
		}
	}
}
