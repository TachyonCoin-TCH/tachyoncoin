# ML-KEM-768 (PQClean clean C)

Vendored from [PQClean](https://github.com/PQClean/PQClean) `crypto_kem/ml-kem-768/clean`
plus `common/fips202.{c,h}` and `common/compat.h`. The implementation is the
public-domain / CC0 PQClean portable C reference for FIPS 203 ML-KEM-768.

`randombytes.c` is local: it fills buffers with libsodium, matching
`third_party/mldsa44`.

Do not edit the PQClean sources. Lattice arithmetic stays in this directory;
the TachyonCoin handshake only calls the KEM API in `api.h`.
