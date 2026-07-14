# Flutter TLS Frida Generator

Generate a Frida agent for authorized Flutter application security testing.

The Python tool accepts an Android `libflutter.so`, an APK/ZIP containing Flutter engines, an iOS `Flutter` binary, or a directory of engine binaries. It emits one JavaScript agent with file-specific hooks when symbols are available, plus runtime native and Android Java fallbacks.

## Scope

Included:

- Dependency-free Python ELF parsing for Android engines.
- Exact symbol discovery for `ssl_verify_peer_cert`, `ssl_crypto_x509_session_verify_cert_chain`, and `X509_verify_cert`.
- File-specific offsets guarded by 32-byte fingerprints.
- APK/ZIP multi-ABI discovery with archive and binary size limits.
- Runtime symbol discovery in loaded Flutter modules.
- OpenSSL/BoringSSL, mbedTLS, and GnuTLS export fallbacks.
- Android Conscrypt, OkHttp, WebView, Cronet, and TrustKit fallbacks.
- Optional IPv4 proxy redirection for IPv4 and IPv6 destination sockets.
- Optional network diagnostics and QUIC blocking.
- Optional user-owned signature databases for stripped engines.

Not included:

- Target binaries, generated agents, analysis reports, offsets, hashes, or client data.
- A bundled third-party byte-signature corpus.
- Anti-Frida bypasses.
- A promise to support every future or privately modified Flutter engine.

## Requirements

- Python 3.9 or newer.
- Frida on the authorized test device and workstation.
- Node.js only when using `node --check` to validate generated JavaScript.

No third-party Python package is required.

## Quick Start

```bash
python3 flutter_tls_universal_generator.py libflutter.so \
  -o flutter_tls_bypass.generated.js

frida -U -f com.example.app -l flutter_tls_bypass.generated.js
```

APK input:

```bash
python3 flutter_tls_universal_generator.py application.apk \
  -o flutter_tls_bypass.generated.js
```

Proxy routing through a documentation-only example address:

```bash
python3 flutter_tls_universal_generator.py application.apk \
  -o flutter_tls_bypass.generated.js \
  --proxy 203.0.113.10:8080 \
  --ports 80,443,8443 \
  --block-quic
```

For Android over USB:

```bash
adb reverse tcp:8080 tcp:8080

python3 flutter_tls_universal_generator.py libflutter.so \
  -o flutter_tls_bypass.generated.js \
  --proxy 127.0.0.1:8080 \
  --ports 443,8443
```

Use `--redirect-all-tcp` when the destination port is unknown. This can disrupt unrelated connections, so use it only in an isolated test environment.

## Options

```text
--proxy IP:PORT          Redirect selected TCP connections to an IPv4 listener.
--ports LIST             Destination ports to redirect. Default: 80,443,8443.
--redirect-all-tcp       Redirect every TCP destination except the proxy itself.
--block-quic             Fail common UDP/QUIC attempts to encourage TCP fallback.
--aggressive-java        Replace Java SSLContext trust managers globally.
--no-java                Disable Android Java fallbacks.
--no-native-fallbacks    Disable generic native TLS hooks.
--quiet-network          Disable DNS and connection logging.
--signature-db FILE      Load a user-owned signature database.
--report FILE            Write sensitive target analysis metadata to JSON.
--verbose-profile        Print sensitive target metadata and hook details.
--self-test              Run lightweight built-in parser checks before generation.
```

Run `python3 flutter_tls_universal_generator.py --help` for the complete CLI.

## Signature Databases

No byte signatures are bundled. This avoids redistributing unlicensed corpora and keeps ownership explicit.

Supply signatures you created or have permission to use:

```json
{
  "android": {
    "arm64": [
      {
        "id": "my-owned-arm64-pattern",
        "role": "ssl_verify_peer_cert",
        "retval": 0,
        "pattern": "AA BB ?? C? DD"
      }
    ]
  }
}
```

Supported platforms: `android`, `ios`, `windows`, `linux`.

Supported architectures: `arm64`, `arm`, `x64`, `x86`.

Supported roles and required return values:

| Role | Return |
| --- | ---: |
| `ssl_verify_peer_cert` | `0` |
| `ssl_crypto_x509_session_verify_cert_chain` | `1` |
| `X509_verify_cert` | `1` |

Use the database:

```bash
python3 flutter_tls_universal_generator.py libflutter.so \
  --signature-db signatures.json \
  -o flutter_tls_bypass.generated.js
```

The loader rejects unknown platforms, architectures, roles, return semantics, malformed patterns, duplicate IDs, and invalid Thumb metadata.

## Reports And Privacy

Reports are opt-in because they contain target metadata:

```bash
python3 flutter_tls_universal_generator.py libflutter.so \
  -o flutter_tls_bypass.generated.js \
  --report private-analysis.json
```

Report fields can include source paths, SHA-256 hashes, build IDs, offsets, and function fingerprints. Treat reports and generated agents as engagement artifacts. Do not commit them to public repositories.

Default console output is a redacted summary. `--verbose-profile` prints source paths, hashes, build IDs, offsets, symbols, and detailed warnings; use it only when terminal logs are private.

Generated JavaScript is also sensitive. File-specific agents contain target-derived offsets and fingerprints. When `--signature-db` is used, the complete supplied signature database is embedded in the generated agent. Sharing that JavaScript can disclose client binary characteristics or redistribute signatures beyond their license.

The repository `.gitignore` blocks common binaries, generated agents, and reports by default.

## How Resolution Works

1. Parse ELF symbols and executable segments.
2. Build target-specific offsets and fingerprints for exact matches.
3. Scan a supplied signature database when one is configured.
4. At runtime, enumerate Flutter symbols.
5. Apply generic native TLS fallbacks.
6. Apply Android Java fallbacks when enabled.
7. Install optional network routing and diagnostics.

The generated script validates target-specific fingerprints before replacing a function. A mismatch is logged and skipped.

## Limitations

Stripped engines without a supplied matching signature may remain unresolved. Additional pinning can live in `libapp.so`, a native SDK, Cronet, a custom Dart callback, another process, or a protection product.

Proxy redirection requires an IPv4 listener. IPv6 destination sockets are redirected using an IPv4-mapped address. Platform socket behavior and app network stacks can still prevent routing.

`--block-quic` cannot guarantee TCP fallback. Some applications fail closed when QUIC is unavailable.

## Development

```bash
./setup.sh
python3 -m unittest discover -s tests -v
python3 -m compileall -q flutter_tls_universal_generator.py tests
```

Generated JavaScript check:

```bash
node --check flutter_tls_bypass.generated.js
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## Authorization

Use this project only on applications, devices, and environments you own or are explicitly authorized to test. You are responsible for complying with applicable law, contracts, and engagement scope.

## License

MIT. See [LICENSE](LICENSE).
