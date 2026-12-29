# batch-worker-kit

Minimal zero-dependency Go runner for executing AEAD-encrypted (`AES-256-GCM`) stateless HTTP and compute jobs with silent logging and signed encrypted callbacks.

## Design

- **Zero external dependencies**: built strictly on Go standard library (`crypto/aes`, `crypto/cipher`, `crypto/hmac`, `crypto/sha256`, `net/http`).
- **End-to-end encrypted payloads**: job inputs and callback outputs are encrypted with `AES-256-GCM` using `job_ref` as associated data (AAD).
- **Fail-closed callback delivery**: validates `CALLBACK_URL` and `CALLBACK_HMAC_SECRET` before running the job, signs canonical requests with HMAC-SHA256 using `CALLBACK_SIG_HEADER` (defaults to `X-Webhook-Signature`), and retries transient transport/5xx errors.
- **Bounded batch execution**: rejects empty or oversized batches (`> 16` items), propagates per-item failures into top-level `ok`, and bounds serialized output size before encryption.
- **Silent output**: never logs decrypted inputs, target URLs, headers, callback URLs, or response bodies.
- **SSRF guard**: enforces `https://` and blocks loopback, RFC1918, link-local, CGNAT, and private IPv6 destinations on every redirect hop.

## License

MIT
