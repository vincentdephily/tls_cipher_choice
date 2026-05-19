# TLS Cipher Choice

A Go project demonstrating TLS cipher negotiation between a client and server.

## Test code

- `listen(ciphers, cert)`: One-shot server supporting given servers and any TLS version 
- `connect(ciphers, maxtLS, minTLS)`: One-shot client connects asking for suite list and protocol version
- `check(...)` runs both and returns the negociatedlient cipher/version
- Various testcases (see comments in-line)
- Also implemented in Python (openssl) and Rust (rustls) for comparison

Run it:

```bash
./generate_certs.sh
go run main.go
python main.py
cargo run
```

## Findings and Background info

### TLS 1.2

The Go stdlib actually never honors cipher preference, so we might as well sort the list to reduce the chance of propagating config differences that do not make a difference.

However, Go used to ([until 1.17](https://go.dev/blog/tls-cipher-suites)) honor cipher preferences, and other implementations (rustls, python/openssl) honor it as well. So the behavior *is* surprising, and should probably be mentioned in our docs. It's not inconceivable that the behavior changes again in the future (for example, python has different preferences), so there's an argument to be made for future-proofing by keeping the user's cipher preferences as configured.

### TLS 1.3

When TLS 1.3 is negociated, Go completely ignores the config and uses its own list/preference. This also seems documentation-worthy, so users do not fruitlessly try to set a cipher list.

Again, other implementations differ, by having a different hardcoded list (python/openssl), or by allowing user control (rustls). So the same future-proof-by-not-sorting argument could be made as for TLS 1.2.

### Misc

While the Go API silently ignores the given config, the Python API doesn't allow setting TLS1.3 ciphers (since it would ignore them anyway), and the Rustls API refuses invalid cipher/version combinations instead of failing at handshake time.