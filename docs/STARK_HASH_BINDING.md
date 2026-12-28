# STARK hash binding: truncated `hash_to_field` versus 4-limb encoding

This note compares the pre-activation STARK public-input encoding with the
v2 encoding that activates at height 160000. It describes binding strength
only. It does not change consensus.

An external review asked for a precise account of the old 8-byte
`hash_to_field` map. The numbers below follow the code in `src/stark.cpp`.

## The two encodings

A Tachyon Coin hash is 32 bytes.

**v1 (before height 160000).** `hash_to_field` copies the first 8 bytes as a
little-endian `uint64_t` and reduces that integer into the Goldilocks field
`p = 2^64 - 2^32 + 1`. The remaining 24 bytes are discarded. A rollup batch
then exposes four field elements: truncated old root, truncated new root,
truncated DA commitment, and `tx_count`. Withdrawals and unshields likewise
bind a receiver by `hash_to_field(receiver)`.

**v2 (from height 160000).** `hash_to_limbs` splits the same 32 bytes into
four little-endian 8-byte limbs and reduces each limb independently. A
rollup batch public input is:

```text
[rule=2, old0..old3, new0..new3, da0..da3, tx_count, id0, id1, id2]
```

Receivers are bound as four limbs of the 32-byte account id. `RollupBatch`
and `RollupWithdraw` also bind `rollup_id` as three limbs.

The AIR still sees only field elements. Binding the extra limbs means the
verifier rejects a proof whose public inputs are not exactly those four
reduced limbs of the 32-byte values in the transaction or chain state.

## Collision and second-preimage work factors

These figures are for the encoding map itself. They are not the STARK
soundness of FRI, which remains about 96 bits at blowup 8 with 32 queries
(`kStarkSecurityBits`). Binding a wider public input does not raise FRI
soundness.

### v1 `hash_to_field`

The map looks at 64 bits, then reduces modulo `p`. Almost every 64-bit
string is already in range: `2^64 - p = 2^32 - 1`, so only about `2^{-32}`
of random 8-byte prefixes wrap.

- **Second preimage of a fixed 32-byte value.** An attacker who may choose
  a different 32-byte string only needs the same first 8 bytes, or a first
  8-byte integer that reduces to the same field element. Matching an
  8-byte prefix is free if the attacker already controls the other 24
  bytes. If the attacker must grind a structured hash, the work is about
  `2^64` evaluations, not `2^256`.
- **Collision.** Two independently chosen 32-byte values collide when their
  truncated prefixes agree after reduction. Birthday work on a 64-bit
  image is about `2^32` evaluations. If the attacker can set the 32-byte
  strings directly, a collision is immediate: keep the first 8 bytes and
  change any later byte.

The 24 discarded bytes are not mixed in. SHA-256 collision resistance of
the original 32-byte hash does not repair that truncation.

### v2 four-limb encoding

Each limb is an 8-byte chunk reduced modulo `p`. The encoding therefore
depends on all 32 bytes.

- **Second preimage.** For a random hash, each limb is already canonical
  with probability about `1 - 2^{-32}`. A second preimage must reproduce
  every reduced limb. Ignoring the rare wrap aliases, that is a 256-bit
  matching problem. Wrap aliases exist: a limb `x < 2^32 - 1` also equals
  `x + p` as a 64-bit integer. At most one alias exists per limb, so a
  32-byte value has only a handful of encodings that reduce to the same
  four field elements. Those aliases do not restore a 64-bit truncation.
- **Collision.** Birthday work on a nearly 256-bit image is far beyond
  practical attack. The encoding is still not injective, because each
  limb reduction can wrap, but the collision space is the product of four
  ~64-bit limbs, not one truncated limb.

Goldilocks reduction is a small perturbation on top of the 8-byte split.
It is not a substitute for hashing the 32 bytes into the field.

## Effect of Goldilocks reduction

`goldilocks_reduce(x)` subtracts `p` once when `x >= p`. For a uniformly
random 64-bit limb:

- most values stay unchanged;
- values in `[p, 2^64)` map onto `[0, 2^32 - 1)`.

So two distinct 8-byte strings can become the same field element. That is
true for both v1 and each v2 limb. Under v1 this aliasing sits on top of
an already 64-bit truncation. Under v2 an attacker who wants a second
preimage of a *specific* 4-limb tuple must still match all four reduced
limbs. Finding any wrap is about `2^32` work per limb; finding a wrap that
also hits a chosen reduced value is not a 64-bit shortcut around the other
three limbs.

Canonical field checks in the verifier reject public inputs `>= p`. The
reduction happens when the node builds public inputs from hashes, not when
it accepts an arbitrary integer from the proof.

## What an attacker could achieve against the old encoding

The old map lets two different 32-byte values share one STARK public
input. Concrete consequences, limited to what the encoding actually
fails to bind:

1. **Rollup state root high bytes.** After a valid v1 batch proof, the
   node stores the 32-byte `new_root` from the transaction. The proof only
   constrains `hash_to_field(new_root)`. An operator can change bytes
   8..31 of `new_root` and keep a verifying proof. Later batches read
   `hash_to_field` of the stored root, so the truncated limb stays
   consistent while the stored 32-byte root is not the value the AIR
   constrained. Anyone who treats the stored root as a 256-bit commitment
   is trusting 64 bits of binding.
2. **DA commitment and old root.** The same truncation applies. A DA
   blob whose commitment differs only after byte 8 is indistinguishable
   to the v1 proof.
3. **Receiver binding.** Withdraw and unshield check
   `hash_to_field(receiver)`. A different 32-byte account id with the same
   first 8 bytes satisfies the proof check. Grinding a second `tch1` or
   `tchq1` id with a chosen 8-byte prefix is about `2^64` work, not
   `2^256`. Collision between two attacker-chosen ids is about `2^32`.
4. **No `rollup_id` in the v1 public inputs.** A v1 proof is not bound to
   a particular rollup instance by the STARK statement. Consensus still
   looks up the rollup named in the transaction and checks the operator
   key and old root, but the proof itself can be reused for another
   instance whose truncated roots match.

What the old encoding does **not** by itself give an attacker:

- It does not forge a STARK. FRI, Merkle openings, and AIR checks still
  have to pass for the truncated public inputs.
- It does not skip the transaction signature. The v5 signing preimage
  already covers the 32-byte roots and the proof bytes.
- It does not mint TCH or bypass escrow accounting. Those checks live in
  `apply_stark_inplace`.

v2 closes the truncation and `rollup_id` gaps in the public inputs. It
does not change FRI parameters, proof size limits, or signature rules
except for the separately gated ML-DSA context at the same height.

## Honest limits of the upgrade

- Four Goldilocks limbs are a full-width encoding of 32 bytes, with rare
  reduction aliases. They are not a 256-bit collision-resistant hash of
  those bytes.
- Pre-activation blocks stay on the v1 rules so history still verifies.
  The weaker binding remains a property of those historical proofs.
- Mempool admission and block execution both rebuild public inputs from
  the same helpers. This document does not describe a new rule.
