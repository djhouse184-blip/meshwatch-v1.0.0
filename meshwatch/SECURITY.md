# Security model

- Transport frames (hello/gossip/hb/snap/events/beacon) are HMAC-SHA256 signed with a key derived from the shared passphrase (PBKDF2-SHA256, 120k iterations).
- Hello handshakes carry timestamp+nonce; handshakes older than 180s are rejected.
- Events are signed by the origin node and forwarded unchanged; receivers verify before storing.
- Mesh membership is trust-on-key: possession of the passphrase = member.
- Limits: one shared symmetric key (no per-node identity keys yet), plaintext UDP discovery, no message encryption at rest or in transit.
- Hardening roadmap: per-node Ed25519 keys with passphrase only signing enrollment, encrypted gossip, web TLS, rate limiting, ingest endpoint for mobile OS.