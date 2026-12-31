# Third-Party Miners (XMRig and SRBMiner-Multi)

## Why Stock XMRig Cannot Mine Tachyon Coin Unmodified

Tachyon Coin uses standard **RandomX v1.2.1** with the exact same VM parameters as Monero (`rx/0`),
and compares the top 64 bits of the 32-byte little-endian hash against the target in the same order as XMRig.
XMRig's maximum blob size (`Job::kMaxBlobSize = 408`) also already fits Tachyon Coin's 184-byte (pre-DAG)
and 216-byte (BlockDAG) headers.

The single incompatibility is the **nonce byte offset**:

- Tachyon Coin's header places the 4-byte little-endian nonce at byte offset **180** (`bytes 180..183`).
- Stock XMRig hardcodes `Job::nonceOffset()` to **39** for `rx/0` (and **147** for `rx/yada`), with no
  Stratum parameter to override it.
- In Tachyon Coin's header, bytes `39..42` lie inside the 32-byte `parent` block hash (`36..67`), and
  bytes `147..150` lie inside the 32-byte `miner` payout key (`132..163`).

Because RandomX hashes the exact byte sequence `blob[0..size)`, no pool-side or proxy-side remapping
can make unmodified stock XMRig mine valid Tachyon Coin blocks:
- Reordering the blob changes the RandomX hash output.
- Letting XMRig mutate bytes `39..42` produces an invalid block with a nonexistent parent.
- Letting XMRig mutate bytes `147..150` sends the block reward to an unspendable random key.

Other RandomX coins such as Wownero, Zephyr, and Salvium work with stock XMRig only because they are
CryptoNote forks whose block hashing blob already puts the nonce at offset 39. YadaCoin (`rx/yada`,
nonce at offset 147) similarly required an explicit patch in XMRig.

## Pool-Side Support (Already Built Into `pool/tachyon_pool.py`)

`pool/tachyon_pool.py` auto-detects both protocols on the same Stratum port (default `3333`):

- **Tachyon Coin native miner**: `mining.subscribe` / `mining.authorize` / `mining.notify` / `mining.submit`
- **XMRig / CryptoNote JSON-RPC**: `login` / `job` / `submit` / `keepalived`

For XMRig clients, the pool sends:
- `blob`: 184-byte or 216-byte header hex
- `seed_hash`: 64-hex-char RandomX key
- `target`: 16-hex-char (8-byte little-endian) top-64-bit share target
- `algo`: `"rx/tachyon"`
- `nonce_offset`: `180`
- `height`: current block height

## XMRig Patch

Apply `patches/xmrig-tachyon.patch` to upstream XMRig (v6.22.2+) and build normally with CMake.
Then run:

```bash
xmrig -o 67.217.243.187:3333 -a rx/tachyon -u YOUR_TCHQ1_ADDRESS.worker1 -p x
```

## Requesting Support in SRBMiner-Multi

SRBMiner-Multi is closed-source, so adding `rx/tachyon` requires a small change by its maintainer
(doktor83 on GitHub / Bitcointalk / Discord). Technical specification to share:

- **Algorithm**: Standard RandomX v1.2.1 (exact same configuration as `rx/0`)
- **Blob length**: 216 bytes on mainnet BlockDAG (184 bytes pre-DAG)
- **Nonce**: 4-byte little-endian uint32 at byte offset **180**
- **Target comparison**: Standard little-endian 256-bit hash <= target (top 64-bit LE target sent in Stratum `target`)
- **Stratum protocol**: Standard CryptoNote JSON-RPC (`login`, `job`, `submit`, `keepalived`) on `67.217.243.187:3333`
- **Algo identifier**: `rx/tachyon` (job also includes `"nonce_offset": 180`)
- **Reference implementation**: `https://github.com/TachyonCoin-TCH/tachyoncoin`
