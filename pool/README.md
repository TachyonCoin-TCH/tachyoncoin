# Tachyon Coin Stratum mining pool

`tachyon_pool.py` is a zero-sync Stratum pool server for Tachyon Coin (TCH).
Miners connect with `tachyoncoin-pool-miner` and do not need to download the
chain. The pool asks a local node for block templates, verifies every share
with the node's real proof-of-work code (RandomX after the RandomX activation,
SHA-256d before it) through `libtachyon_pow.so`, submits solved blocks back to
the node, accounts rewards with PPLNS in SQLite, and pays miners automatically.

The Python server uses only the standard library.

## Build

From the repository root:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)" --target tachyoncoin-node tachyoncoin-wallet tachyon_pow tachyoncoin-pool-miner
sudo install -m 755 build/libtachyon_pow.so /usr/local/lib/libtachyon_pow.so
```

## Node RPC methods used by the pool

These methods are protected by the node's `rpc_token` where noted:

- `tachyoncoin_getBlockTemplate` (requires `rpc_token`): returns a candidate
  block header, target, RandomX seed and template id. Works on leader and
  follower nodes.
- `tachyoncoin_submitBlock` (requires `rpc_token`): accepts a solved template
  (`template_id` + `nonce`) or a raw `block_hex`. A follower node without the
  sequencer key can accept a valid submission; the block is signed only when
  the sequencer key is configured.
- `tachyoncoin_verifyPow`: checks a header against a target.

Keep the node RPC on `127.0.0.1` and keep `rpc_token` out of the repository.

## Run the pool

```sh
python3 pool/tachyon_pool.py \
  --rpc-url http://127.0.0.1:9732 \
  --rpc-token "$POOL_RPC_TOKEN" \
  --pool-address tchq1... \
  --pool-wallet /var/lib/tachyoncoin/pool/pool-wallet.json \
  --wallet-bin /usr/local/bin/tachyoncoin-wallet \
  --pow-lib /usr/local/lib/libtachyon_pow.so \
  --db /var/lib/tachyoncoin/pool/pool.sqlite3 \
  --stratum-host 0.0.0.0 --stratum-port 3333 \
  --api-host 127.0.0.1 --api-port 8090 \
  --fee-pct 1.0 --min-payout 1.0 --confirmations 600 --min-confirm-age 1800
```

Defaults: PPLNS with a 1% pool fee, minimum payout 1 TCH, payouts after 600
confirmations and at least 1,800 seconds, share difficulty multiplier 4, and a
minimum share difficulty of 16. Per-worker vardiff may rise above the live
network difficulty so a fast rig is not stuck at the 16-hash floor; every
accepted share is still checked against the network block target. The pool
rejects stale-tip shares before RandomX verification, retargets per-worker
share difficulty toward one share every 8 seconds, and keeps the existing
`/api/pool/stats` keys while also publishing MiningPoolStats aliases
(`hashrate`, `workers`, `fee`, `height`, `last_block`). Auto-payouts send at
most one transfer per cycle and wait until the previous pool-wallet
transaction is confirmed, because the wallet signs with the confirmed account
nonce. A node rejection such as `that nonce is already pending` is treated as
a pre-broadcast failure and refunded. A payout left `in_flight` (wallet timeout, connection reset, crash or restart mid-send, unknown error) is reconciled from chain state after 180 seconds: the pool records the pool-wallet nonce before sending, refunds the row when that nonce was never used and nothing from the pool wallet is pending, marks it sent when the matching transfer is found on chain, and refunds it when a different transaction spent that nonce. While any pool-wallet transaction is pending (for example while no blocks are being produced) it waits. Rows created before this change infer the nonce from the previous sent payout. Pass `--dry-run-payouts` to record
payouts without sending them. The pool wallet file holds a private
key; keep it readable only by the pool user.

## Read-only stats API

The API listens on `127.0.0.1:8090` by default and only answers `GET`:

- `/api/pool/stats` pool miners, workers, hashrate, blocks found, fee and payout settings, plus MiningPoolStats aliases (`hashrate`, `workers`, `fee`, `height`, `last_block`, `last_block_time`)
- `/api/pool/blocks` recent blocks found by the pool
- `/api/pool/payouts` recent payouts
- `/api/pool/miner/<tchq1 or tch1 address>` stats for one miner. Accepts legacy `tch1` and post-quantum `tchq1` addresses, ignores surrounding whitespace, lowercases mixed-case hex, and rejects bad prefixes, lengths, hex, checksums, or account types.

## Mine to the pool

```sh
./build/tachyoncoin-pool-miner --pool HOST:3333 --backup-pool BACKUP:3333 --address tchq1... --worker rig1 --threads 4 --mode light
```

`--mode fast` uses the RandomX dataset (about 2.5 GB RAM) and is faster;
`--mode light` (default) uses about 256 MB. Payouts go to the `tchq1...`
or legacy `tch1...` address you pass.

## Mine to the pool on macOS

Apple Silicon (`arm64`) and Intel (`x86_64`) Macs use the same pool miner.
The official pool is `67.217.243.187:3333` (also `pool.tachyon-coin.com:3333`).

```sh
bash scripts/install-macos.sh
```

The installer uses the Xcode command line tools and Homebrew, builds or
unpacks the miner, keeps an existing wallet in `~/.tachyoncoin`, creates a
`tchq1` wallet when that directory has none, checks downloads with
`shasum -a 256`, and starts:

```sh
~/tachyoncoin-pool-miner/tachyoncoin-pool-miner --pool 67.217.243.187:3333 --address tchq1... --threads 2 --mode light
```

From a source checkout you can also build just the miner:

```sh
brew install cmake pkg-config openssl@3 libsodium secp256k1 nlohmann-json curl leveldb googletest
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(sysctl -n hw.logicalcpu)" --target tachyoncoin-pool-miner tachyoncoin-wallet
./build/tachyoncoin-wallet keygen --quiet --out ~/.tachyoncoin/miner-wallet.json
./build/tachyoncoin-pool-miner --pool 67.217.243.187:3333 --address tchq1... --threads 2 --mode light
```

RandomX JIT on Apple Silicon uses `MAP_JIT` and `pthread_jit_write_protect_np`.
If a future Mac build cannot enable the JIT, the interpreter still produces
the same hashes and is slower. Huge pages are optional; mining falls back to
normal pages when 2 MB superpages are not available.

## Pool wallet migration to ML-DSA-44

The payout wallet can be an ML-DSA-44 key file (`scheme: ml-dsa-44`, `tchq1` address). `tachyoncoin-wallet transfer` already signs with that scheme. Nonce reconciliation still keys off the address in the active wallet file.

Do this on the pool host. Do not commit wallet files. The generate step never prints the private key.

1. Stop or pause pool payouts. Confirm there is no pending pool-wallet transaction and no unresolved `in_flight` payout.
2. Generate the new wallet:
   `python3 pool/migrate_pool_wallet.py generate --wallet-bin /usr/local/bin/tachyoncoin-wallet --new-wallet /var/lib/tachyoncoin/pool/pool-wallet-mldsa.json`
   Re-running generate leaves an existing ML-DSA file unchanged.
3. Check status:
   `python3 pool/migrate_pool_wallet.py status --rpc http://127.0.0.1:9732 --old-wallet /var/lib/tachyoncoin/pool/pool-wallet.json --new-wallet /var/lib/tachyoncoin/pool/pool-wallet-mldsa.json`
   Require `pq_active` true.
4. Sweep the old balance after payouts are idle:
   `python3 pool/migrate_pool_wallet.py sweep --i-have-stopped-payouts --rpc http://127.0.0.1:9732 --wallet-bin /usr/local/bin/tachyoncoin-wallet --old-wallet /var/lib/tachyoncoin/pool/pool-wallet.json --new-wallet /var/lib/tachyoncoin/pool/pool-wallet-mldsa.json`
5. Point the pool at the new file and restart the pool:
   `python3 pool/migrate_pool_wallet.py switch --pool-env /etc/tachyoncoin/pool.env --new-wallet /var/lib/tachyoncoin/pool/pool-wallet-mldsa.json --state /var/lib/tachyoncoin/pool/wallet-migration.json`
6. Rollback, only after the new wallet has no pending outgoing transaction:
   `python3 pool/migrate_pool_wallet.py rollback --pool-env /etc/tachyoncoin/pool.env --state /var/lib/tachyoncoin/pool/wallet-migration.json`
   Then restart the pool. If the sweep already confirmed, send the funds back from the ML-DSA wallet to the old address.

Keep the old Ed25519 key file until the sweep is confirmed. After the switch, new payouts use the new wallet nonce. Do not switch while the old wallet still has unresolved `in_flight` rows.
