# batch-worker-kit

Minimal zero-dependency Go runner for executing AEAD-encrypted (`AES-256-GCM`) stateless HTTP and compute jobs with silent logging and signed encrypted callbacks.

## Design

- **Zero external dependencies**: built strictly on Go standard library (`crypto/aes`, `crypto/cipher`, `crypto/hmac`, `crypto/sha256`, `net/http`).
- **End-to-end encrypted payloads**: job inputs and callback outputs are encrypted with `AES-256-GCM` using `job_ref` as associated data (AAD).
- **Silent output**: never logs decrypted inputs, target URLs, headers, callback URLs, or response bodies.
- **SSRF guard**: enforces `https://` and blocks loopback, RFC1918, link-local, CGNAT, and private IPv6 destinations on every redirect hop.

## License

MIT
