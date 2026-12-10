package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"slices"
	"strings"
	"time"
)

// verbose is set by the -v flag. In standard mode we only log one line per
// testcase; in verbose mode we also log what each handshake asked for.
var verbose bool

// debug logs only in verbose mode.
func debug(format string, v ...any) {
	if verbose {
		log.Printf(format, v...)
	}
}

// result logs a testcase outcome, separated by a blank line in verbose mode
func result(format string, v ...any) {
	if verbose {
		format += "\n"
	}
	log.Printf(format, v...)
}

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
	debug("Listen ciph=[%v] curve=[%v]", names(cipherSuites), curveNames(curves))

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
	debug("Server read %s\n", buf)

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
	debug("Connect ver=[%s-%s] ciph=[%v] curve=[%v]", tls.VersionName(minTLSVersion), tls.VersionName(maxTLSVersion), names(cipherSuites), curveNames(curves))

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
	flag.BoolVar(&verbose, "v", false, "verbose")
	flag.Parse()

	cert, err := tls.LoadX509KeyPair("server.crt", "server.key")
	if err != nil {
		log.Fatalf("failed to load certificate: %v", err)
		return
	}

	v10 := uint16(tls.VersionTLS10)
	v11 := uint16(tls.VersionTLS11)
	v12 := uint16(tls.VersionTLS12)
	v13 := uint16(tls.VersionTLS13)

	s_all := []uint16{}
	for _, s := range tls.CipherSuites() {
		s_all = append(s_all, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		s_all = append(s_all, s.ID)
	}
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

	g_all := []tls.CurveID{
		tls.CurveP256,
		tls.CurveP384,
		tls.CurveP521,
		tls.X25519,
		tls.X25519MLKEM768,     // Added in Go 1.24
		tls.SecP256r1MLKEM768,  // Added in Go 1.26
		tls.SecP384r1MLKEM1024, // Added in Go 1.26
		//tls.MLKEM1024,          // Added in Go 1.27
	}
	g_base := []tls.CurveID{
		tls.X25519MLKEM768,
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
	}
	g_preferp256 := []tls.CurveID{
		tls.CurveP256,
		tls.CurveP384,
		tls.X25519MLKEM768,
		tls.X25519,
	}
	g_pxxx := []tls.CurveID{
		tls.CurveP256,
		tls.CurveP384,
	}
	x25mlkem := tls.X25519MLKEM768
	x25 := tls.X25519
	p256 := tls.CurveP256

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
		{"Any cipher", s_base, s_base, g_base, v12, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
		// Server ignores thes client preference and uses its hardcoded preference
		// And with TLS 1.3, cipherSuite config is completely ignored, using hardcoded list instead
		{"Any cipher, reverted", s_base_rev, s_base_rev, g_base, v12, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
		{"AES, want 256", s_aes_prefer_256, s_aes_256, g_base, v12, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
		{"ECDHE, want 256", s_ecdhe_prefer_256, s_ecdhe_256, g_base, v12, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
		{"AES, want chacha", s_chacha, s_chacha, g_base, v12, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
		{"AES, want incompatible", s_aes_128, s_aes_256, g_base, v12, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
		// When forcing TLS1.2, newer ciphers are filtered out, order still doesn't matter
		{"Any cipher, tls1.2", s_base, s_base, g_base, v12, v12, "", v12, "ECDHE_RSA_WITH_AES_128", x25},
		{"Any cipher, reversed, tls1.2", s_base_rev, s_base_rev, g_base, v12, v12, "", v12, "ECDHE_RSA_WITH_AES_128", x25},
		{"ECDHE, prefer 256", s_ecdhe_prefer_256, s_ecdhe_prefer_256, g_base, v12, v12, "", v12, "ECDHE_RSA_WITH_AES_128", x25},
		// But list of cipher is honored
		{"ECDHE, prefer 128", s_ecdhe_prefer_128, s_ecdhe_prefer_128, g_base, v12, v12, "", v12, "ECDHE_RSA_WITH_AES_128", x25},
		{"ECDHE, want 256", s_ecdhe_prefer_256, s_ecdhe_256, g_base, v12, v12, "", v12, "ECDHE_RSA_WITH_AES_256", x25},
		// Disjoint cipher list fails the handshake
		{"AES, disjoint wants", s_ecdhe_256, s_ecdhe_128, g_base, v12, v12, "handshake failure", 0, "", 0},
		// Illegal cipher/version combination fails at handshake time too
		{"AES, tls1.2", s_aes_128, s_aes_128, g_base, v12, v12, "handshake failure", 0, "", 0},
		// MinTLSVersion doesn't matter, only the effectively negociated version
		{"prefer CHACHA for 1.3", s_mixed, s_mixed, g_base, v13, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
		{"prefer CHACHA for 1.2-1.3", s_mixed, s_mixed, g_base, v12, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
		{"prefer AES128 for 1.2", s_mixed, s_mixed, g_base, v12, v12, "", v12, "ECDHE_RSA_WITH_AES_128", x25},
		// Concerning curves, Go ignores the preference order but honors the list, even wih TLS 1.3
		{"prefer P256 for 1.2", s_base, s_base, g_preferp256, v12, v12, "", v12, "ECDHE_RSA_WITH_AES_128", x25},
		{"prefer P256 for 1.3", s_base, s_base, g_preferp256, v13, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
		{"only Pxxx for 1.2", s_base, s_base, g_pxxx, v12, v12, "", v12, "ECDHE_RSA_WITH_AES_128", p256},
		{"only Pxxx for 1.3", s_base, s_base, g_pxxx, v13, v13, "", v13, "AES_128_GCM_SHA256", p256},
		{"favorite curve for 1.3", s_base, s_base, g_all, v13, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
		// Empty groups/ciphers
		{"empty ciphers", []uint16{}, []uint16{}, g_all, v13, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
		{"empty groups", s_base, s_base, []tls.CurveID{}, v13, v13, "", v13, "AES_128_GCM_SHA256", x25mlkem},
	}

	for _, tc := range testCases {
		debug("==== %s ====", tc.name)
		resVer, resCiph, resGrp, err := check(tc.srvCerts, tc.cliCerts, tc.curves, tc.minVersion, tc.maxVersion, cert)
		if !strings.Contains(err, tc.expectErr) {
			result("FAILED: %s: expected err '%s', got '%s'", tc.name, tc.expectErr, err)
		} else if resVer != tc.expectVer {
			result("FAILED: %s: expected ver '%s', got '%s'", tc.name, tls.VersionName(tc.expectVer), tls.VersionName(resVer))
		} else if !strings.Contains(resCiph, tc.expectCiph) {
			result("FAILED: %s: expected cipher '%s', got '%s'", tc.name, tc.expectCiph, resCiph)
		} else if resGrp != tc.expectGrp {
			result("FAILED: %s: expected curve '%s', got '%s'", tc.name, tc.expectGrp, resGrp)
		} else if tc.expectErr != "" {
			result("OK    : %s: got err=%s", tc.name, err)
		} else {
			result("OK    : %s: got ver=%s ciph=%s cur=%s", tc.name, tls.VersionName(resVer), resCiph, resGrp)
		}
	}

	debug("==== supported namedgroups ====")
	// TLS 1.0 and 1.1 are not supported. The MLKEM curves are only supported by TLS 1.3
	support := []string{}
	for _, ver := range []uint16{v10, v11, v12, v13} {
		support = support[:0]
		ver_s := tls.VersionName(ver)
		for _, grp := range g_all {
			_, _, _, err := check(s_base, s_base, []tls.CurveID{grp}, ver, ver, cert)
			if err == "" {
				support = append(support, grp.String())
			} else {
				debug("Protocol %s group %s\t %s", ver_s, grp, err)
			}
		}
		result("%s: Negociates NamedGroups %v", ver_s, support)
	}

	debug("==== supported ciphersuites ====")
	// Skipping v10 v11 to speed things up. v13 effectively only ever negotiates its prefered cipher.
	for _, ver := range []uint16{v10, v11, v12, v13} {
		support = support[:0]
		ver_s := tls.VersionName(ver)
		for _, suite := range s_all {
			suite_s := tls.CipherSuiteName(suite)
			_, resCiph, _, err := check([]uint16{suite}, []uint16{suite}, g_all, ver, ver, cert)
			if err != "" {
				debug("Protocol %s suite %s\tfailed connect:%s", ver_s, suite_s, err)
			} else if suite_s != resCiph {
				debug("Protocol %s suite %s\tnegotiated %s", ver_s, suite_s, resCiph)
			} else {
				support = append(support, suite_s)
			}
		}
		result("%s: Negotiates CipherSuites %v", ver_s, support)
	}
}
