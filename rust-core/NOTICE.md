# Source and license notices

The independent protocol implementation uses Xray-core **v26.11.9** and **v26.12.31** as wire references. It does not load, embed or launch the Go core. The original repository is GPL-3.0. This Rust package uses GPL-3.0-or-later. Files explicitly marked `SPDX-License-Identifier: MPL-2.0` retain that license for protocol behavior adapted from Xray. The complete MPL text is in `licenses/XRAY-MPL-2.0.txt`.

References:

- `XTLS/Xray-core`, tag `v26.11.9`, release commit `676eaf6`: `proxy/vless/encryption/{server,common,xor}.go`, `transport/internet/reality/reality.go`, `common/mux/frame.go`, and `common/geodata/consts.go`.
- [XTLS/Xray-core v26.12.31](https://github.com/XTLS/Xray-core/tree/v26.12.31), release commit `b1ed35b`. The packet-up origin and Mux handling follow `transport/internet/splithttp` and `proxy/vless/multiplex`. Browser-specific HTTP/2 and TLS are provided by the client. The standalone Go test fixture in `tools/xhttp_edge.go` uses the Go standard library and is excluded from the production binary.
- REALITY authentication and certificate proof in `src/reality.rs` are an independent Rust adaptation of the above wire behavior. TLS 1.3 uses vendored rustls 0.23.46 with local handshake, certificate and record-shaping changes, documented in `vendor/rustls/PATCHES.md`. The implementation captures a live target's initial handshake characteristics and applies limited target-derived ServerHello and initial record shaping; a separate metadata probe verifies the target's certificate chain and hostname. This does not establish full fingerprint, timing, PSK/resumption or post-handshake equivalence, or an anti-detection guarantee. No Go REALITY source is embedded or launched.
- `BLAKE3-team/BLAKE3`, tag `1.8.7`: `reference_impl/reference_impl.rs`, adapted in `src/blake3_reference.rs`. This file is distributed under its upstream Apache-2.0 option; see `licenses/BLAKE3-APACHE-2.0.txt`. The local version hashes complete binary contexts with the reference compression rounds and a one-shot subtree traversal. The blake3 crate handles key material.

Cryptographic operations use the exact RustCrypto, ring and rustls dependency versions in `Cargo.toml` and `Cargo.lock`. This new integration has interoperability and regression tests; it has not undergone an independent security audit.
