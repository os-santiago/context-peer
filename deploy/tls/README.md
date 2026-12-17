`gen-tls.sh` writes the hub's TLS files here: `ca.pem`, `server-cert.pem` and
`server-key.pem` (mode 600). This directory is mounted into the hub and used by
`../nats-tls.conf`. The CA private key and the client certificates live in
`../pki/`, which is never mounted. PEM files here and everything in `../pki/`
are git-ignored. See the README section "Remote agents".
