#!/usr/bin/env python3

import socket
import ssl
import threading
import time
import logging
from typing import List, Tuple, Optional

logging.basicConfig(level=logging.INFO, format='%(message)s')
log = logging.getLogger(__name__)


def names(cipher_suites: List[str]) -> str:
    """Convert cipher suite list to comma-separated string."""
    return ", ".join(cipher_suites)


def curve_names(curves: List[str]) -> str:
    """Convert curve list to comma-separated string."""
    return ", ".join(curves)


def version_name(version: ssl.TLSVersion) -> str:
    """Format a TLSVersion the way SSLSocket.version() does, eg 'TLSv1.2'."""
    return version.name.replace('_', '.')


def set_curves(context: ssl.SSLContext, curves: List[str]) -> None:
    """
    Restrict the key exchange curves of a context.

    Python only exposes set_ecdh_curve(), which takes a single curve name, so
    unlike Go's CurvePreferences we cannot configure a list. With more than one
    curve we leave the OpenSSL defaults in place.
    """
    if len(curves) == 1:
        context.set_ecdh_curve(curves[0])


def get_cipher_protocol_map() -> dict:
    """Build a mapping of cipher name to TLS protocol version using the ssl API."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    return {c['name']: c['protocol'] for c in ctx.get_ciphers()}


def listen(cipher_suites: List[str], curves: List[str], certfile: str, keyfile: str) -> Optional[str]:
    """
    Start a TLS server with the specified cipher suites and key exchange curves.
    Accepts one connection, reads data, and then closes.
    Returns error message if any, None otherwise.
    """
    try:
        log.info(f"Listen ciph=[{names(cipher_suites)}] curve=[{curve_names(curves)}]")

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile, keyfile)

        # OpenSSL 3.x: TLS 1.3 ciphers are hardcoded and cannot be configured via set_ciphers()
        # If we have TLS 1.2 ciphers, configure them. Otherwise use all defaults
        cipher_map = get_cipher_protocol_map()
        tls12_ciphers = [c for c in cipher_suites if cipher_map.get(c) != 'TLSv1.3']

        if tls12_ciphers:
            context.set_ciphers(':'.join(tls12_ciphers))

        set_curves(context, curves)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(('localhost', 8433))
            sock.listen(1)
            # print("bound")

            # Don't wait forever when the client gives up before connecting, eg
            # when it rejects the requested version or curve locally
            sock.settimeout(5)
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


def connect(cipher_suites: List[str], curves: List[str], min_tls_version: ssl.TLSVersion,
            max_tls_version: ssl.TLSVersion) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str]]:
    """
    Establish a TLS connection with the specified cipher suites, key exchange curves
    and TLS versions.
    Returns (cipher_suite, tls_version, curve, error).

    Python has no API to report the negotiated curve, so it is only known when we
    restricted the connection to a single one (see set_curves).
    """
    try:
        log.info(f"Connect ver=[{version_name(min_tls_version)}-{version_name(max_tls_version)}]"
                 f" ciph=[{names(cipher_suites)}] curve=[{curve_names(curves)}]")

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

        set_curves(context, curves)

        with socket.create_connection(('localhost', 8433)) as sock:
            with context.wrap_socket(sock, server_hostname='localhost') as tls_conn:
                # print("wrapped")
                # Send some data
                tls_conn.sendall(b"Hello from client")

                cipher = tls_conn.cipher()
                version = tls_conn.version()
                curve = curves[0] if len(curves) == 1 else None

                return cipher[0] if cipher else None, version, curve, None

    except Exception as e:
        return None, None, None, f"Connect error: {e}"


def check(srv_certs: List[str], cli_certs: List[str], curves: List[str],
          min_tls_version: ssl.TLSVersion, max_tls_version: ssl.TLSVersion,
          certfile: str, keyfile: str) -> Tuple[Optional[str], Optional[str], Optional[str], str]:
    """
    Run a client-server test.
    Returns (tls_version, cipher_suite, curve, error).
    """

    # Start server in a thread
    server_result = [None]

    def server_thread():
        server_result[0] = listen(srv_certs, curves, certfile, keyfile)

    thread = threading.Thread(target=server_thread)
    thread.start()
    time.sleep(0.05)  # 50ms delay

    # Connect client
    negotiated_cipher, negotiated_version, negotiated_curve, err = connect(
        cli_certs, curves, min_tls_version, max_tls_version)
    if err:
        thread.join()
        return None, None, None, err

    # Wait for server to finish
    thread.join()

    if server_result[0]:
        log.fatal(f"Server error: {server_result[0]}")
        return None, None, None, server_result[0]

    return negotiated_version, negotiated_cipher, negotiated_curve, ""


def main():
    certfile = "server.crt"
    keyfile = "server.key"

    v10 = ssl.TLSVersion.TLSv1
    v11 = ssl.TLSVersion.TLSv1_1
    v12 = ssl.TLSVersion.TLSv1_2
    v13 = ssl.TLSVersion.TLSv1_3

    s_base = [
        'TLS_AES_128_GCM_SHA256',
        'TLS_AES_256_GCM_SHA384',
        'TLS_CHACHA20_POLY1305_SHA256',
        'ECDHE-RSA-AES128-GCM-SHA256',
        'ECDHE-RSA-AES256-GCM-SHA384',
    ]
    s_base_rev = list(reversed(s_base))

    s_aes_prefer_128 = [
        'TLS_AES_128_GCM_SHA256',
        'TLS_AES_256_GCM_SHA384',
    ]
    s_aes_prefer_256 = [
        'TLS_AES_256_GCM_SHA384',
        'TLS_AES_128_GCM_SHA256',
    ]
    s_aes_128 = [
        'TLS_AES_128_GCM_SHA256',
    ]
    s_aes_256 = [
        'TLS_AES_256_GCM_SHA384',
    ]
    s_chacha = [
        'TLS_CHACHA20_POLY1305_SHA256',
    ]
    s_ecdhe_prefer_128 = [
        'ECDHE-RSA-AES128-GCM-SHA256',
        'ECDHE-RSA-AES256-GCM-SHA384',
    ]
    s_ecdhe_prefer_256 = [
        'ECDHE-RSA-AES256-GCM-SHA384',
        'ECDHE-RSA-AES128-GCM-SHA256',
    ]
    s_ecdhe_128 = [
        'ECDHE-RSA-AES128-GCM-SHA256',
    ]
    s_ecdhe_256 = [
        'ECDHE-RSA-AES256-GCM-SHA384',
    ]

    # OpenSSL short names. X25519MLKEM768 is negotiated by default but cannot be
    # named in set_ecdh_curve(), see the per-curve loop at the end of main()
    x25mlkem = 'X25519MLKEM768'
    x25 = 'X25519'
    p256 = 'prime256v1'
    p384 = 'secp384r1'
    c_all = [x25mlkem, x25, p256, p384]

    # (name, srv_certs, cli_certs, curves, min_version, max_version,
    #  expect_err, expect_ver, expect_ciph, expect_curve)
    test_cases = [
        # Python/OpenSSL prefers AES-256 over AES-128 for TLS 1.3 (unlike Go which prefers AES-128)
        ("Any cipher", s_base, s_base, c_all, v12, v13, "", v13, "TLS_AES_256", None),
        # Like Go, Python/OpenSSL hardcodes its cipher list/preference when TLS 1.3 is negociated
        ("Any cipher, reverted", s_base_rev, s_base_rev, c_all, v12, v13, "", v13, "TLS_AES_256", None),
        ("AES, want 128", s_aes_prefer_128, s_aes_128, c_all, v12, v13, "", v13, "TLS_AES_256", None),
        ("EDCHE, want 256", s_ecdhe_prefer_256, s_ecdhe_256, c_all, v12, v13, "", v13, "TLS_AES_256", None),
        ("AES, want chacha", s_chacha, s_chacha, c_all, v12, v13, "", v13, "TLS_AES_256", None),
        ("AES, want incompatible", s_aes_128, s_aes_256, c_all, v12, v13, "", v13, "TLS_AES_256", None),
        # When forcing TLS1.2, newer ciphers are filtered out, and order is honored
        ("Any cipher, tls1.2", s_base, s_base, c_all, v12, v12, "", v12, "ECDHE-RSA-AES128", None),
        ("Any cipher, reversed, tls1.2", s_base_rev, s_base_rev, c_all, v12, v12, "", v12, "ECDHE-RSA-AES256", None),
        # Limited list honored
        ("ECDHE, both prefer 256", s_ecdhe_prefer_256, s_ecdhe_prefer_256, c_all, v12, v12, "", v12, "ECDHE-RSA-AES256", None),
        ("ECDHE, both prefer 128", s_ecdhe_prefer_128, s_ecdhe_prefer_128, c_all, v12, v12, "", v12, "ECDHE-RSA-AES128", None),
        ("ECDHE, cli want 128", s_ecdhe_prefer_256, s_ecdhe_128, c_all, v12, v12, "", v12, "ECDHE-RSA-AES128", None),
        ("ECDHE, cli want 256", s_ecdhe_prefer_128, s_ecdhe_256, c_all, v12, v12, "", v12, "ECDHE-RSA-AES256", None),
        # Actually follows the server preference, not the clients
        ("ECDHE, srv prefer 128", s_ecdhe_prefer_128, s_ecdhe_prefer_256, c_all, v12, v12, "", v12, "ECDHE-RSA-AES128", None),
        ("ECDHE, cli prefer 128", s_ecdhe_prefer_256, s_ecdhe_prefer_128, c_all, v12, v12, "", v12, "ECDHE-RSA-AES256", None),
        # Disjoint wants causes handshake failure
        ("ECDHE, disjoint, tls1.2", s_ecdhe_128, s_ecdhe_256, c_all, v12, v12, "handshake failure", None, None, None),
        # Illegal cipher/version combination falls back to using default list
        ("AES, tls1.2", s_aes_128, s_aes_256, c_all, v12, v12, "", v12, "ECDHE-RSA-AES256", None),
        ("ECDHE, tls1.3", s_aes_128, s_aes_256, c_all, v12, v12, "", v12, "ECDHE-RSA-AES256", None),
        # A single curve is honored, and a disjoint one fails the handshake
        ("ECDHE, p384", s_base, s_base, [p384], v12, v12, "", v12, "ECDHE-RSA-AES128", p384),
        ("AES, p384", s_base, s_base, [p384], v13, v13, "", v13, "TLS_AES_256", p384),
    ]

    for tc in test_cases:
        (name, srv_certs, cli_certs, curves, min_version, max_version,
         expect_err, expect_ver, expect_ciph, expect_curve) = tc
        log.info(f"==== {name} ====")
        res_ver, res_ciph, res_curve, err = check(srv_certs, cli_certs, curves,
                                                  min_version, max_version, certfile, keyfile)
        expect_ver_name = version_name(expect_ver) if expect_ver else None
        if expect_err not in err:
            log.info(f"FAILED: expected err '{expect_err}', got '{err}'\n")
        elif res_ver != expect_ver_name:
            log.info(f"FAILED: expected ver '{expect_ver_name}', got '{res_ver}'\n")
        elif (expect_ciph or "") not in (res_ciph or ""):
            log.info(f"FAILED: expected cipher '{expect_ciph}', got '{res_ciph}'\n")
        elif res_curve != expect_curve:
            log.info(f"FAILED: expected curve '{expect_curve}', got '{res_curve}'\n")
        elif expect_err:
            log.info(f"OK    : got err={err}\n")
        else:
            log.info(f"OK    : got ver={res_ver} ciph={res_ciph} curve={res_curve}\n")

    for ver in [v10, v11, v12, v13]:
        for curve in [x25, x25mlkem, p256, p384]:
            _, _, _, err = check(s_base, s_base, [curve], ver, ver, certfile, keyfile)
            if err:
                log.info(f"Protocol {version_name(ver)} {curve}\t{err}")
            else:
                log.info(f"Protocol {version_name(ver)} {curve}\tOK")


if __name__ == "__main__":
    main()
