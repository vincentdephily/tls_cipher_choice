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
[GODEBUG=fips140=on] [GOLANG_FIPS=1] go run main.go [-v]
python main.py
cargo run
```

Run the Go testcases against the OCP builder toolchain (needs `oc registry login`
for registry.ci.openshift.org):

```bash
export VARIANT=os50
podman build -t tls_cipher_choice.$VARIANT .
podman run --rm tls_cipher_choice.$VARIANT [-v]
podman run --rm -e GODEBUG=fips140=on tls_cipher_choice.$VARIANT [-v]
```

## Findings and Background info

### TLS 1.2

The Go stdlib never honors cipher or curve preference.

However, Go used to ([until 1.17](https://go.dev/blog/tls-cipher-suites)) honor cipher preferences, and other implementations (rustls, python/openssl) honor it as well. So the behavior *is* surprising, and should probably be mentioned in our docs. It's not inconceivable that the behavior changes again in the future (for example, python has different preferences), so there's an argument to be made for future-proofing by keeping the user's cipher preferences as configured.

### TLS 1.3

When TLS 1.3 is negociated, Go completely ignores the config and uses its own list/preference.
The list of groups (but not the preference) is honored.
This also seems documentation-worthy, so users do not fruitlessly try to set a cipher list.

Again, other implementations differ, by having a different hardcoded list (python/openssl), or by allowing user control (rustls). So the same future-proof-by-not-sorting argument could be made as for TLS 1.2.

### FIPS

When running in FIPS mode, some cipherssuites and namedgroups get disabled.
Go has a "native" and an "openssl" FIPS provider, with the openssl one only supporting older, non-PQC groups. There are multiple ways to select FIPS:
* System-wide using `fips=1` at boottime or writing to [/proc/sys/crypto/fips_enabled](https://www.kernel.org/doc/html/latest/admin-guide/sysctl/crypto.html#fips-enabled)
* At launchtime using [GODEBUG=fips140=on/auto/off/only](https://go.dev/doc/security/fips140#the-fips140-godebug-option) (go backend)
* At launchtime using `GOLANG_FIPS=1` (openssl backend)
* At compiletime using `--tags no_openssl` (disables openssl backend)

The Go 1.26+ toolset used/maintained by Red Hat (and by extension OpenShift) only enables the native FIPS provider.
This FIPS provider drops the `X25519` group, the `CHACHA20_POLY1305_SHA256` TLS 1.3 cipher, and many TLS 1.2 ciphers.

### Misc

While the Go API silently ignores the given config, the Python API doesn't allow setting TLS1.3 ciphers (since it would ignore them anyway), and the Rustls API refuses invalid cipher/version combinations instead of failing at handshake time.