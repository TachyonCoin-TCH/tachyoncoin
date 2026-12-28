# ML-DSA-44 transaction signatures

Tachyon Coin signs `sha256(signing_preimage)` with **pure** ML-DSA-44.
That is FIPS 204 `ML-DSA.Sign` over a 32-byte message, with a context
string. It is not NIST HashML-DSA.

## What the code does

`Transaction::hash()` is SHA-256 of the canonical signing preimage
(`TACH.tx.v2` / `v3` / `v4` / `v5`). `PqKeypair::sign_hash` passes that
32-byte digest to `pqcrystals_dilithium2_ref_signature` as the message
`M`, together with a context:

- before height 160000, the context is empty (`ctx = nullptr`, length 0);
- from height 160000, the context is the ASCII string
  `TachyonCoin/tx/v6`.

Verification uses the same single context for the height of the block
that would include the transaction. Mempool admission uses the next
block height (`tip + 1`).

The signing context is selected by block height, so exactly one context is ever valid at any given height; nodes never try multiple contexts.

A signature created with the empty context does not verify under
`TachyonCoin/tx/v6`, and the reverse is also true. Wallets read
`pq_sig_ctx` from `tachyoncoin_getChainHead` and sign with that one
value.

## Pure ML-DSA versus HashML-DSA

FIPS 204 defines two application interfaces:

- **ML-DSA.Sign / ML-DSA.Verify** (pure mode). The caller supplies the
  message `M` and an optional context `ctx` of at most 255 bytes. The
  algorithm hashes `ctx` into the signature transcript. No OID is
  required.
- **HashML-DSA.Sign / HashML-DSA.Verify** (pre-hash mode). The caller
  supplies a message, a context, and a hash-function OID. The algorithm
  first computes `PH_M = H(M)` under that OID and signs a domain-separated
  encoding of the pre-hash, the OID, and the context.

Tachyon Coin uses the first interface. The 32-byte SHA-256 digest is
simply the message `M`. The implementation does not call HashML-DSA, does
not encode an OID, and does not set the HashML-DSA domain separator.

This is distinct from HashML-DSA even though both constructions hash
before signing. A HashML-DSA verifier that expects an OID and a pre-hash
wrapper will not accept these signatures. A pure ML-DSA verifier that is
given the same 32-byte digest and the same context will.

## Why this is acceptable

- FIPS 204 pure ML-DSA is defined for arbitrary messages. A 32-byte
  SHA-256 digest is a valid `M`.
- Application-level hashing of the preimage is already how the rest of
  the transaction format works: the signature covers `tx.hash()`, not
  the raw preimage bytes. Ed25519 transactions use the same digest.
- Domain separation is provided by the preimage magic (`TACH.tx.v3` and
  later), the chain id inside that preimage, and, from height 160000,
  the FIPS 204 context `TachyonCoin/tx/v6`.
- Using pure mode avoids claiming HashML-DSA interoperability the node
  does not implement. External tools must verify with pure ML-DSA-44,
  message = `sha256(signing_preimage)`, and the height-selected context.

The construction would be the wrong API if a caller advertised
HashML-DSA or mixed the two modes. Tachyon Coin does not do that.

## Context rules

| Next block height | Valid ML-DSA-44 context |
| --- | --- |
| `< 160000` | empty |
| `>= 160000` | `TachyonCoin/tx/v6` |

The owner decided to keep the non-empty context at block 160000. This
document does not change that rule.

The signing context is selected by block height, so exactly one context is ever valid at any given height; nodes never try multiple contexts.

Nodes do not fall back from `TachyonCoin/tx/v6` to the empty context, or
the reverse, when a signature fails. Historical blocks continue to
verify with the empty context because each block is checked at its own
height.
