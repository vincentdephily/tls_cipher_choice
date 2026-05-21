#!/usr/bin/env python3

import socket
import ssl
import threading
import time
import logging
from typing import List, Tuple, Optional

logging.basicConfig(level=logging.INFO, format='%(message)s')
log = logging.getLogger(__name__)

# Cipher suite mappings (OpenSSL names used by Python's ssl module)
# TLS 1.3 ciphers
TLS_AES_128_GCM_SHA256 = 'TLS_AES_128_GCM_SHA256'
TLS_AES_256_GCM_SHA384 = 'TLS_AES_256_GCM_SHA384'
TLS_CHACHA20_POLY1305_SHA256 = 'TLS_CHACHA20_POLY1305_SHA256'

# TLS 1.2 ciphers
TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 = 'ECDHE-RSA-AES128-GCM-SHA256'
TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 = 'ECDHE-RSA-AES256-GCM-SHA384'

# TLS version constants
TLS_1_2 = ssl.TLSVersion.TLSv1_2
TLS_1_3 = ssl.TLSVersion.TLSv1_3


def names(cipher_suites: List[str]) -> str:
    """Convert cipher suite list to comma-separated string."""
    return ", ".join(cipher_suites)


def get_cipher_protocol_map() -> dict:
    """Build a mapping of cipher name to TLS protocol version using the ssl API."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    return {c['name']: c['protocol'] for c in ctx.get_ciphers()}


def listen(cipher_suites: List[str], certfile: str, keyfile: str) -> Optional[str]:
    """
    Start a TLS server with the specified cipher suites.
    Accepts one connection, reads data, and then closes.
    Returns error message if any, None otherwise.
    """
    try:
        log.info(f"Listen {names(cipher_suites)}")

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile, keyfile)

        # OpenSSL 3.x: TLS 1.3 ciphers are hardcoded and cannot be configured via set_ciphers()
        # If we have TLS 1.2 ciphers, configure them. Otherwise use all defaults
        cipher_map = get_cipher_protocol_map()
        tls12_ciphers = [c for c in cipher_suites if cipher_map.get(c) != 'TLSv1.3']

        if tls12_ciphers:
            context.set_ciphers(':'.join(tls12_ciphers))

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(('localhost', 8433))
            sock.listen(1)
            # print("bound")

            conn, addr = sock.accept()
            # print("wrapped")
            with context.wrap_socket(conn, server_side=True) as tls_conn:
                # print("accepted")
                # Read some data
                data = tls_conn.recv(1024)
                # log.info(f"Server read {data}")

        return None

    except Exception as e:
        return f"Server error: {e}"


def connect(cipher_suites: List[str], min_tls_version: ssl.TLSVersion,
            max_tls_version: ssl.TLSVersion) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """
    Establish a TLS connection with the specified cipher suites and TLS versions.
    Returns (cipher_suite, tls_version, error).
    """
    try:
        log.info(f"Connect {min_tls_version.name}-{max_tls_version.name} {names(cipher_suites)}")

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE  # InsecureSkipVerify for testing
        context.minimum_version = min_tls_version
        context.maximum_version = max_tls_version

        # OpenSSL 3.x: TLS 1.3 ciphers are hardcoded and cannot be configured via set_ciphers()
        # If we have TLS 1.2 ciphers, configure them. Otherwise use all defaults
        cipher_map = get_cipher_protocol_map()
        tls12_ciphers = [c for c in cipher_suites if cipher_map.get(c) != 'TLSv1.3']
        if tls12_ciphers:
            context.set_ciphers(':'.join(tls12_ciphers))

        with socket.create_connection(('localhost', 8433)) as sock:
            with context.wrap_socket(sock, server_hostname='localhost') as tls_conn:
                # print("wrapped")
                # Send some data
                tls_conn.sendall(b"Hello from client")

                cipher = tls_conn.cipher()
                version = tls_conn.version()

                return cipher[0] if cipher else None, version, None

    except Exception as e:
        return None, None, f"Connect error: {e}"


def check(srv_certs: List[str], cli_certs: List[str],
          min_tls_version: ssl.TLSVersion, max_tls_version: ssl.TLSVersion,
          certfile: str, keyfile: str) -> str:
    """Run a client-server test and return the negotiated cipher suite."""

    # Start server in a thread
    server_result = [None]

    def server_thread():
        server_result[0] = listen(srv_certs, certfile, keyfile)

    thread = threading.Thread(target=server_thread)
    thread.start()
    time.sleep(0.05)  # 50ms delay

    # Connect client
    negotiated_cipher, negotiated_version, err = connect(cli_certs, min_tls_version, max_tls_version)
    if err:
        thread.join()
        return err

    # Wait for server to finish
    thread.join()

    if server_result[0]:
        log.fatal(f"Server error: {server_result[0]}")
        return server_result[0]

    # Simplify cipher name for comparison (remove protocol prefix)
    # cipher_display = negotiated_cipher
    # if cipher_display:
    #     # Remove common prefixes for cleaner output
    #     cipher_display = cipher_display.replace('TLS_', '').replace('ECDHE-RSA-', 'ECDHE_RSA_WITH_')
    #     cipher_display = cipher_display.replace('-', '_')

    return f"{negotiated_version} {negotiated_cipher}"


def main():
    certfile = "server.crt"
    keyfile = "server.key"

    v12 = TLS_1_2
    v13 = TLS_1_3

    s_base = [
        TLS_AES_128_GCM_SHA256,
        TLS_AES_256_GCM_SHA384,
        TLS_CHACHA20_POLY1305_SHA256,
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    ]
    s_base_rev = list(reversed(s_base))

    s_aes_prefer_128 = [
        TLS_AES_128_GCM_SHA256,
        TLS_AES_256_GCM_SHA384,
    ]
    s_aes_prefer_256 = [
        TLS_AES_256_GCM_SHA384,
        TLS_AES_128_GCM_SHA256,
    ]
    s_aes_128 = [
        TLS_AES_128_GCM_SHA256,
    ]
    s_aes_256 = [
        TLS_AES_256_GCM_SHA384,
    ]
    s_chacha = [
        TLS_CHACHA20_POLY1305_SHA256,
    ]
    s_ecdhe_prefer_128 = [
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    ]
    s_ecdhe_prefer_256 = [
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    ]
    s_ecdhe_128 = [
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    ]
    s_ecdhe_256 = [
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    ]

    test_cases = [
        # Python/OpenSSL prefers AES-256 over AES-128 for TLS 1.3 (unlike Go which prefers AES-128)
        ("Any cipher", s_base, s_base, v12, v13, "TLS_AES_256"),
        # Like Go, Python/OpenSSL hardcodes its cipher list/preference when TLS 1.3 is negociated
        ("Any cipher, reverted", s_base_rev, s_base_rev, v12, v13, "TLS_AES_256"),
        ("AES, want 128", s_aes_prefer_128, s_aes_128, v12, v13, "TLS_AES_256"),
        ("EDCHE, want 256", s_ecdhe_prefer_256, s_ecdhe_256, v12, v13, "TLS_AES_256"),
        ("AES, want chacha", s_chacha, s_chacha, v12, v13, "TLS_AES_256"),
        ("AES, want incompatible", s_aes_128, s_aes_256, v12, v13, "TLS_AES_256"),
        # When forcing TLS1.2, newer ciphers are filtered out, and order is honored
        ("Any cipher, tls1.2", s_base, s_base, v12, v12, "ECDHE-RSA-AES128"),
        ("Any cipher, reversed, tls1.2", s_base_rev, s_base_rev, v12, v12, "ECDHE-RSA-AES256"),
        # Limited list honored
        ("ECDHE, both prefer 256", s_ecdhe_prefer_256, s_ecdhe_prefer_256, v12, v12, "ECDHE-RSA-AES256"),
        ("ECDHE, both prefer 128", s_ecdhe_prefer_128, s_ecdhe_prefer_128, v12, v12, "ECDHE-RSA-AES128"),
        ("ECDHE, cli want 128", s_ecdhe_prefer_256, s_ecdhe_128, v12, v12, "ECDHE-RSA-AES128"),
        ("ECDHE, cli want 256", s_ecdhe_prefer_128, s_ecdhe_256, v12, v12, "ECDHE-RSA-AES256"),
        # Actually follows the server preference, not the clients
        ("ECDHE, srv prefer 128", s_ecdhe_prefer_128, s_ecdhe_prefer_256, v12, v12, "ECDHE-RSA-AES128"),
        ("ECDHE, cli prefer 128", s_ecdhe_prefer_256, s_ecdhe_prefer_128, v12, v12, "ECDHE-RSA-AES256"),
        # Disjoint wants causes handshake failure
        ("ECDHE, disjoint, tls1.2", s_ecdhe_128, s_ecdhe_256, v12, v12, "handshake failure"),
        # Illegal cipher/version combination falls back to using default list
        ("AES, tls1.2", s_aes_128, s_aes_256, v12, v12, "ECDHE-RSA-AES256"),
        ("ECDHE, tls1.3", s_aes_128, s_aes_256, v12, v12, "ECDHE-RSA-AES256"),
    ]

    for tc in test_cases:
        name, srv_certs, cli_certs, min_version, max_version, expect = tc
        log.info(f"==== {name} ====")
        result = check(srv_certs, cli_certs, min_version, max_version, certfile, keyfile)

        if expect and expect not in result:
            log.fatal(f"FAILED: expected '{expect}', got '{result}'\n")
        else:
            log.info(f"OK     : got '{result}'\n")


if __name__ == "__main__":
    main()
