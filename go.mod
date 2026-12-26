module github.com/johnvexcoder/nexora-agent

go 1.23

// The module targets Go 1.23, whose defaults predate ML-KEM. Turn on the
// hybrid post-quantum key exchange (X25519MLKEM768) for mTLS to the Core.
godebug tlsmlkem=1
