# TachyonCoin

## Start mining in 1 minute

```bash
./ui/start-mining.sh
```

That builds `tachyoncoin-node` when it is missing, creates a wallet in `ui/data/` (that directory stays on this machine and is not committed), starts a testnet leader that pays the block subsidy to the wallet, and serves the miner at http://127.0.0.1:8080.

The screen walks through a new key, a backup download, the network, and START MINING. Testnet is the default. `./ui/start-mining.sh mainnet` runs the real chain (see below). `./ui/start-mining.sh regtest` uses an easy local chain so a block shows up quickly. If no node is running, the screen says NODE OFFLINE, shows that command, and leaves START MINING off until the node answers.

TachyonCoin is a CPU-mined proof-of-work chain. Mainnet uses RandomX and a 1-second GHOSTDAG BlockDAG. A blue block currently pays 0.08333333 TCH. New wallets default to ML-DSA-44 (`tchq1`). Bitcoin anchoring and the xSAT bridge stay off on mainnet.

The native coin is **TCH**. 1 TCH = 100,000,000 base units. TCH is created only by the block subsidy. Fees are paid in TCH.

Payment guidance, pool failover, solo mining, checkpoints, and deep-split recovery are in `docs/CONFIRMATIONS.md`, `docs/SOLO_MINING.md`, `docs/CHECKPOINTS.md`, and `docs/DEEP_SPLIT.md`.

## Launch mainnet from your own computer

```bash
./ui/start-mining.sh mainnet
```

This builds the node, wallet and miner if they are missing (2 compile jobs; set `TACHYON_JOBS` to change that), creates your mainnet keys on this computer in `~/.tachyoncoin/mainnet-keys`, writes `~/.tachyoncoin/mainnet.conf`, starts the leader (P2P on 0.0.0.0:9733, RPC on 127.0.0.1:9732 only, faucet, anchoring and the bridge off), and opens the miner at http://127.0.0.1:8080. Back up `~/.tachyoncoin` and never share it. On Windows, use WSL Ubuntu. To let others join, forward TCP 9733 on your router and give them `~/.tachyoncoin/mainnet-join.conf` with `--addnode HOST:9733`. `./ui/stop-mining.sh` stops the node. The full steps are in [docs/MAINNET_DEPLOY.md](docs/MAINNET_DEPLOY.md#launch-from-your-own-computer).

## Transaction lifecycle

1. A client builds `{sender, receiver, amount, fee, nonce}`, hashes the canonical bytes with SHA-256, signs that hash, and submits the transaction to the leader over JSON-RPC (`tachyoncoin_sendTransaction`). New wallets default to NIST FIPS 204 ML-DSA-44 (`tchq1` addresses, `TACH.tx.v3`). Existing Ed25519 wallets keep signing `TACH.tx.v2` with `tch1` addresses.
2. The leader checks the signature and the nonce, then executes the slot. Transactions declare the accounts they write. Non-overlapping lock sets run in one parallel wave; conflicting transactions run in later waves of the same slot. State is an account-based sparse Merkle tree. The leader returns a signed preconfirmation. That preconfirmation is soft.
3. The same slot is sealed into a proof-of-work block. Before block 14,700 the header was double-SHA256. From block 14,700 the proof of work is RandomX, and a blue BlockDAG block pays 0.08333333 TCH plus fees. The post-state root is stored in LevelDB.
4. When enough blocks, transactions, or time have accumulated, the leader writes the batch blob to the local data-availability directory and signs a statement with the mock prover. The statement covers `prev_root`, `new_root`, `batch_hash`, and `da_commitment`.
5. On mainnet, Bitcoin anchoring stays off. A payment is in a block once it is included. Ordinary payments use 6 confirmations. A payment of 10,000 TCH or more uses 16 confirmations. Those counts are guidance, not finality. See `docs/CONFIRMATIONS.md`.
6. A wallet reads the transaction and its confirmation count from a node or the gateway. It does not treat a soft receipt as settlement.

## Issuance

TCH follows a capped subsidy. The era-0 reward is 50 TCH per 600 blue blocks, so each blue block pays 0.08333333 TCH. Every 300,000 pre-DAG-equivalent blocks the era reward halves. The 30,000,000 TCH cap is unchanged.

| Constant | Value |
| --- | --- |
| Cap | 30,000,000 TCH (`3,000,000,000,000,000` base units) |
| Initial subsidy | 50 TCH (`5,000,000,000` base units) |
| Halving interval | 300,000 ten-minute-equivalent blocks (180,000,000 one-second blue blocks after block 14,700) |
| Scheduled supply | 29,999,999.967 TCH (`2,999,999,996,700,000` base units) |
| Unissued gap | 0.033 TCH (`3,300,000` base units) |
| Eras with a non-zero reward | 33 (the subsidy shifts from `5,000,000,000` down to `1`) |

There is no premine. Genesis allocations default to zero, and the demo uses zero. A non-zero allocation is counted in `tch_minted` and toward the cap. The dev faucet spends TCH the miner has already earned. It does not mint.

The coinbase may include fees. Newly minted TCH is `coinbase − fees`. Fees are recycled, not new supply. If the coinbase is smaller than the fees, nothing is minted and the difference is burned. A coinbase above the subsidy plus fees is rejected. A mint that would pass the cap is rejected.

`tachyoncoin_getsupply` reports the circulating mint, the cap, and the current reward.

Halvings count in ten-minute-equivalent heights. Before block 14,700 each block was a 10-minute block, so the two are the same. Since block 14,700 (1-second GHOSTDAG BlockDAG), 600 blue blocks make one ten-minute-equivalent block, and each blue block pays the era reward ÷ 600 (about 0.0833 TCH in era 0). Red blocks pay nothing. The equivalent height is `14,700 + (blue score − 14,700) / 600`, and the real blue score where an era starts is `14,700 + (equivalent height − 14,700) × 600`. For example, era 1 starts at blue score 171,194,700, not at block 300,000.

Cumulative supply in the table is the total after that era has produced 300,000 ten-minute-equivalent blocks. The year is the start of the era at one ten-minute-equivalent block every 10 minutes, which means 600 one-second blue blocks every 10 minutes after block 14,700 (`height × 10 / (60 × 24 × 365.25)`). If blocks arrive slower than one per second, every date moves later by the same factor.

| Era | First ten-minute-equivalent height | Reward per ten-minute-equivalent block (TCH) | Cumulative (TCH) | Approx. year |
| --- | --- | --- | --- | --- |
| 0 | 0 | 50.00000000 | 15000000.00000000 | 0.00 |
| 1 | 300000 | 25.00000000 | 22500000.00000000 | 5.70 |
| 2 | 600000 | 12.50000000 | 26250000.00000000 | 11.41 |
| 3 | 900000 | 6.25000000 | 28125000.00000000 | 17.11 |
| 4 | 1200000 | 3.12500000 | 29062500.00000000 | 22.82 |
| 5 | 1500000 | 1.56250000 | 29531250.00000000 | 28.52 |
| 6 | 1800000 | 0.78125000 | 29765625.00000000 | 34.22 |
| 7 | 2100000 | 0.39062500 | 29882812.50000000 | 39.93 |
| 8 | 2400000 | 0.19531250 | 29941406.25000000 | 45.63 |
| 9 | 2700000 | 0.09765625 | 29970703.12500000 | 51.33 |
| 10 | 3000000 | 0.04882812 | 29985351.56100000 | 57.04 |
| 11 | 3300000 | 0.02441406 | 29992675.77900000 | 62.74 |
| 12 | 3600000 | 0.01220703 | 29996337.88800000 | 68.45 |
| 13 | 3900000 | 0.00610351 | 29998168.94100000 | 74.15 |
| 14 | 4200000 | 0.00305175 | 29999084.46600000 | 79.85 |
| 15 | 4500000 | 0.00152587 | 29999542.22700000 | 85.56 |
| 16 | 4800000 | 0.00076293 | 29999771.10600000 | 91.26 |
| 17 | 5100000 | 0.00038146 | 29999885.54400000 | 96.97 |
| 18 | 5400000 | 0.00019073 | 29999942.76300000 | 102.67 |
| 19 | 5700000 | 0.00009536 | 29999971.37100000 | 108.37 |
| 20 | 6000000 | 0.00004768 | 29999985.67500000 | 114.08 |
| 21 | 6300000 | 0.00002384 | 29999992.82700000 | 119.78 |
| 22 | 6600000 | 0.00001192 | 29999996.40300000 | 125.48 |
| 23 | 6900000 | 0.00000596 | 29999998.19100000 | 131.19 |
| 24 | 7200000 | 0.00000298 | 29999999.08500000 | 136.89 |
| 25 | 7500000 | 0.00000149 | 29999999.53200000 | 142.60 |
| 26 | 7800000 | 0.00000074 | 29999999.75400000 | 148.30 |
| 27 | 8100000 | 0.00000037 | 29999999.86500000 | 154.00 |
| 28 | 8400000 | 0.00000018 | 29999999.91900000 | 159.71 |
| 29 | 8700000 | 0.00000009 | 29999999.94600000 | 165.41 |
| 30 | 9000000 | 0.00000004 | 29999999.95800000 | 171.12 |
| 31 | 9300000 | 0.00000002 | 29999999.96400000 | 176.82 |
| 32 | 9600000 | 0.00000001 | 29999999.96700000 | 182.52 |

## Mining

The proof-of-work header is 184 bytes: version, chain id hash, parent, transaction root, state root, miner, coinbase, time, compact bits, and nonce. The block id is `SHA256(SHA256(header))` at every height. Before Phase 2 that digest is also the proof of work. From `kRandomXActivationHeight` (mainnet 14700) the proof of work is RandomX of the same header. The digest is compared to the target as a little-endian integer. The canonical chain is the one with the most cumulative work. A heavier side chain replaces the tip, and the node replays state from genesis along that chain.

RandomX keys rotate every 2048 blocks with a 64-block lag. The key is the ancestor block id at that seed height. Validation defaults to light mode (~256 MB cache). Mining can set `consensus.randomx_mode = fast` to build the ~2 GB dataset. At the activation height, difficulty resets to `0x1e0165e9` on mainnet so CPU RandomX hash rates can keep a 10-minute spacing after the SHA-256 era. Height 14700 is inside the window from 14112 to 16128, so bits stay at the reset value through block 16127. The retarget at 16128 measures only the RandomX blocks from 14700 through 16127. Later retargets use a full 2016-block RandomX window.

Every 2016 blocks the target is retargeted toward a 10-minute spacing. The timespan is clamped to between one quarter and four times the target timespan, then the target is clamped to the proof-of-work limit.

`pow_limit_bits` defaults to `0x207fffff` (545259519) on regtest, so tests and the demo mine immediately. Mainnet genesis bits are `0x1e0ffff0`. The built-in mainnet retarget ceiling is `0x1e00fff0`, the same value as `config/tachyoncoin.mainnet.conf`. After block 14,700 the chain uses RandomX, a 1-second BlockDAG, and a blue-block reward of 0.08333333 TCH. How to run a mainnet node is in `docs/MAINNET_DEPLOY.md`.

The leader mines only when `consensus.mine = true`, `tachyoncoin-node --mine`, or `tachyoncoin_generate` is used. `mine = false` never hashes a block on its own, even if the mempool has transactions. `consensus.mine = true` also mines an empty coinbase block every slot. `tachyon-miner` asks the leader to mine through `tachyoncoin_generate`. `tachyoncoin_getmininginfo` reports the tip bits, the next target, the chain work, the active PoW algorithm, and RandomX mode/seed. Genesis must carry the sequencer signature. Later blocks are valid on proof of work, the retarget, and the coinbase rules alone.

After Phase 2, blocks are capped at 1,000,000 weight units (serialized transaction bytes; ML-DSA-44 keys and signatures count in full). The miner fills the template by fee rate while respecting per-account nonces. The minimum fee starts at 4 base units and rises after sustained full blocks, then relaxes toward 4 when blocks are not full. 100% of fees go to the miner. Issuance is unchanged: 30,000,000 TCH hard cap, no tail emission. `tachyoncoin_estimatefee` returns the current floor and a recommended fee.

## Fee model

Every transfer and withdrawal pays:

```text
fee = execution_fee + ceil(anchor_vbytes * sat_per_vb / spread_txs)
```

| Input | Default |
| --- | --- |
| Execution fee | 1 base unit |
| Anchor virtual size | 202 vB |
| Assumed Bitcoin fee rate | 50 sat/vB |
| Spread (target batch) | 4096 transactions |

202 vB is a model, not a measurement of a particular mempool: 68 vB for a P2WPKH input, 31 vB for a change output, 92 vB for an 80-byte `OP_RETURN` output, and 11 vB of transaction overhead.

The default quote is **4 sats**. At an assumed Bitcoin price of $100,000 that is **$0.004**. At $200,000 it is **$0.008**. Both are under $0.01. The fee test checks 5, 10, 20, and 50 sat/vB at $40,000, $60,000, $100,000, $150,000, and $200,000 per BTC. Every default quote in that grid is under one cent. A spread of 8 transactions at 50 sat/vB is intentionally over one cent, and the test checks that too.

The quote uses the target batch size, so the user knows the price before the batch seals. `batch.max_txs`, `batch.max_blocks`, and `batch.max_interval_ms` decide when a batch actually seals. If a batch seals early, the anchor wallet pays the part of the Bitcoin fee that the collected shares do not cover. The user price does not go up.

USD figures use `display_btc_price_usd` in the node config. There is no price oracle. The quoted fee is a TCH amount whose base-unit count equals that satoshi share, so the dollar figure can use a Bitcoin price. xSAT is a different asset: one xSAT base unit is one satoshi of a bridge deposit, by federation policy, not because a market cleared there.

## OP_RETURN layout

Anchor payload, exactly 80 bytes:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | ASCII `TACH` |
| 4 | 1 | version `0x01` (state anchor) |
| 5 | 1 | product tag `0x01` (TachyonCoin) |
| 6 | 2 | reserved, must be zero |
| 8 | 8 | batch number, little-endian |
| 16 | 32 | state root |
| 48 | 32 | batch hash |

Deposit marker, 40 bytes, in the depositor's Bitcoin transaction:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | ASCII `TACH` |
| 4 | 1 | version `0x02` (deposit) |
| 5 | 1 | product tag `0x01` |
| 6 | 2 | reserved, must be zero |
| 8 | 32 | recipient Ed25519 public key |

The credited amount is the value of the output that pays the bridge, in satoshis. It is not a field in the marker.

## Bridge

Bitcoin script cannot verify a TachyonCoin proof, so deposits and withdrawals are a federation multisig. A deposit locks satoshis and, after N confirmations, credits the same number of xSAT base units. It does not mint TCH. A withdrawal burns xSAT and, after the batch is finalized, pays the Bitcoin address. The demo uses a 2-of-3 P2SH. The node holds two keys and can complete a signature. The third key is written to `federation-offline.wif` and is not loaded by the node. That is still a trusted operator: two online keys are enough to move the bridge funds. A BitVM-style unilateral exit is not implemented.

If a deposit that was already credited disappears from the Bitcoin best chain, the bridge pauses and stops paying withdrawals. TachyonCoin does not silently claw the credit back, because the user may already have spent it.

Running a follower without a Bitcoin RPC endpoint means that follower trusts the federation's Ed25519 signature on deposit credits. The demo configures Bitcoin RPC on both nodes, and the follower re-checks each deposit's confirmations, amount, and recipient before it accepts the block.

## Layout

C++20, one static library, four binaries. Persistence is LevelDB. Crypto is OpenSSL (SHA-256), libsodium (Ed25519 and the P2P AEAD), vendored ML-DSA-44, vendored ML-KEM-768, and libsecp256k1 (the federation bridge). JSON is nlohmann/json. Tests are GoogleTest.

## Peer-to-peer encryption

Protocol v4 can encrypt a session after the existing `version` exchange. Two upgraded nodes run a hybrid handshake: X25519 plus ML-KEM-768 (FIPS 203), with both shared secrets combined by HKDF-SHA256 over a transcript hash, in the same spirit as TLS X25519MLKEM768. Application messages then use ChaCha20-Poly1305 with a separate key and counter for each direction. The genesis hash stays the last 32 bytes of `version`, so a v3 node still accepts a v4 advertisement and the two sides continue in plaintext.

`p2p_encryption` is `prefer` (default), `require`, or `off`. `prefer` encrypts when the peer also offers encryption and otherwise stays compatible with older nodes. `require` drops a peer that will not encrypt. `off` speaks plaintext. This is a relay change. It does not change consensus.

The hybrid X25519+ML-KEM-768 transport does not protect against Sybil, eclipse, or unpinned man-in-the-middle attacks. Pin seed identities with `p2p_pin` if you need that check.

The session protects against passive eavesdropping, including harvest-now-decrypt-later of recorded traffic, and against an on-path attacker who can only tamper with ciphertext. Each node has an Ed25519 identity key used to sign its v4 `version` fields, and operators can pin those keys for seed nodes. `tachyoncoin_getPeerInfo` reports whether a peer is encrypted, the session id, and the peer identity. Without a pin, the handshake is not a substitute for a public-key directory: an active man-in-the-middle can still sit between two peers that do not authenticate each other. Encryption also does not stop Sybil identities or eclipse attacks. A `prefer` node that is shown a rewritten v3 `version` will still fall back to plaintext, which is required so old nodes can sync during rollout.

| Piece | Role |
| --- | --- |
| `src/pow.cpp`, `src/types.cpp` | Issuance, proof of work, transactions, blocks |
| `src/state.cpp` | Sparse Merkle tree and parallel execution |
| `src/anchor.cpp`, `src/btc.cpp` | Fees, `OP_RETURN`, Bitcoin Core RPC, bridge scripts |
| `src/node.cpp` | Leader, follower, JSON-RPC, LevelDB |
| `tachyoncoin-wallet` | Keygen, transfer, prove, withdraw |
| `tachyoncoin-demo` | Regtest walkthrough |
| `tachyon-miner` | Asks a leader to mine via `tachyoncoin_generate` |

The mock prover is an Ed25519 signature over the batch statement. It is the stand-in for a later SP1 or RISC Zero prover. Both would consume the same statement.

## Pool mining on a Mac

Pool mining uses `tachyoncoin-pool-miner` and does not download the chain. On a MacBook (Apple Silicon or Intel):

```bash
bash scripts/install-macos.sh
```

That installs Homebrew packages if needed, builds the miner, keeps any wallet already in `~/.tachyoncoin`, creates a `tchq1` wallet when none exists, and starts mining to `67.217.243.187:3333`. Pass an address to mine to a wallet you already have:

```bash
bash scripts/install-macos.sh tchq1YOURADDRESS
```

`TACHYON_NO_START=1 bash scripts/install-macos.sh` installs without starting. New wallets default to `tchq1`, same as Linux. Details are in [pool/README.md](pool/README.md#mine-to-the-pool-on-macos).

## Build

Debian/Ubuntu packages:

```bash
sudo apt-get install build-essential cmake pkg-config libssl-dev libsodium-dev \
  libsecp256k1-dev nlohmann-json3-dev libcurl4-openssl-dev libleveldb-dev libgtest-dev
```

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

On macOS, install the same libraries with Homebrew (`cmake pkg-config openssl@3 libsodium secp256k1 nlohmann-json curl leveldb googletest`) and build with `sysctl -n hw.logicalcpu` in place of `nproc`.

Binaries land in `build/`: `tachyoncoin-node`, `tachyoncoin-wallet`, `tachyon-miner`, and `tachyoncoin-demo`.

## Run the demo

Bitcoin Core 28.x is required. The demo was run against Core 28.1 in regtest. Point `BITCOIND` at the binary, or put `bitcoind` on `PATH`.

```bash
export BITCOIND=/path/to/bitcoind   # optional
./scripts/demo.sh
```

The script configures CMake, builds, and runs `tachyoncoin-demo`. A successful run prints soft preconfirmations, a proved batch, the `OP_RETURN` transaction, anchored and finalized confirmations, a Merkle check against the bytes in that transaction, a reorg and a replacement anchor, an xSAT deposit, a withdrawal paid by the 2-of-3 federation, matching state roots on both nodes, and a restart from disk.

`docker-compose.yml` starts Bitcoin Core in regtest if you want the node separate from the script. The script is the path that was actually run here. Do not point either of them at mainnet. The node refuses a `bitcoin.network` value other than `regtest`, `signet`, or `testnet`, and it also refuses a Core RPC endpoint whose `getblockchaininfo` chain is anything else.

Long-running nodes, after the demo has written configs under its data directory:

```bash
./build/tachyoncoin-node --config data/demo/leader.toml
./build/tachyoncoin-node --mine --config data/demo/leader.toml
./build/tachyoncoin-wallet keygen --out wallet.json
./build/tachyoncoin-wallet keygen --type tch1 --out legacy-wallet.json
./build/tachyoncoin-wallet balance --wallet wallet.json --rpc http://127.0.0.1:PORT
./build/tachyoncoin-wallet fees --rpc http://127.0.0.1:PORT
./build/tachyon-miner --rpc http://127.0.0.1:PORT --blocks 1
```

`config/leader.example.toml` is the same shape without secrets.

## Miner and wallet UI

The miner is a single page under `ui/`. A loopback bridge serves it, holds the wallet key, and speaks JSON-RPC to a local node. Every figure on the screen comes from that node. If nothing answers, the screen says NODE OFFLINE and START MINING stays off. The bridge binds to 127.0.0.1.

`./ui/run.sh` serves the page without starting a node. `TACHYON_UI_PORT` changes the port (default 8080). `TACHYON_RPC` sets the node URL. The key is `ui/data/wallet.json`. A newly created UI wallet is ML-DSA-44 (`tchq1`). NEW KEY keeps that default. LEGACY KEY creates a `tch1` wallet. An existing Ed25519 `wallet.json` still loads and can send and receive.

## Wallets and post-quantum signatures

New wallets created by `tachyoncoin-wallet keygen`, the miner screen, and the miner package default to ML-DSA-44. Those addresses start with `tchq1`. Pass `--type tch1` (or `--ed25519`) to `keygen` to make a legacy `tch1` wallet. The miner screen LEGACY KEY button does the same. `TACHYON_WALLET_TYPE=tch1 ./start-miner.sh` makes a legacy miner wallet on the first start. `./start-miner.sh tchq1...` and `./start-miner.sh tch1...` both accept a payout address after checksum and account-type checks. Existing Ed25519 wallets keep loading, signing, and receiving.

Build the downloadable solo miner zip with `./scripts/pack-miner-zip.sh`. After packing, put the printed SHA-256 into `miner-package/install.sh` and the Mine page, then redistribute `tachyoncoin-miner-mainnet.zip` and `install.sh`.

ML-DSA-44 has been consensus-active on mainnet since block 12,300. Live nodes already accept a transfer to a `tchq1` address and a later ML-DSA-44 spend from that address. This change does not alter consensus rules.

ML-DSA-44 transactions are larger (about 4 KB) because the public key and signature count in full toward block weight. The consensus minimum fee is still an absolute floor, currently 4 base units on an uncongested chain, so a wallet that pays `min_fee` still produces an accepted transaction. `tachyoncoin_estimatefee` can take `weight` or `scheme=ml-dsa-44` so the recommended fee follows that larger size.

This does **not** make TachyonCoin fully quantum-proof. Coins left on an old `tch1` address stay spendable with Ed25519. If that Ed25519 public key is already known, a future quantum computer that can break Ed25519 could forge spends from that address. Moving the balance to a new `tchq1` address removes that particular exposure for coins that have not yet revealed an ML-DSA secret. Holders migrate by creating a new ML-DSA-44 wallet and sending the balance to its `tchq1` address.

START MINING asks the leader to extend the chain. The large figure is the wallet balance in TCH. The first visit creates or imports a key, picks testnet or regtest, and sets the payout address to that wallet. M toggles mining and C copies the address when a text field is not focused. The reward line follows the node. On the production schedule that is 50 TCH, halved every 300,000 blocks.

`cmake --build build --target tachyoncoin-ui` starts the same page.

## Tests

```bash
ctest --test-dir build --output-on-failure
python3 ui/test_ui.py
python3 pool/test_tachyon_pool.py
```

`ctest` covers the 50 TCH / 300,000-block schedule (the sum is 29,999,999.967 TCH), halving boundaries, proof-of-work mining and retarget, an overpaid coinbase, an invalid proof of work, a reorg onto a heavier chain, `tachyoncoin_getsupply` and `tachyoncoin_getmininginfo`, parallel execution, the fee grid, the 2-of-3 P2SH address vector, two nodes agreeing after a restart, and the regtest demo when `bitcoind` can be found. Without `bitcoind`, the regtest test skips and the rest still run. The UI tests check that a new wallet defaults to `tchq1`, that an explicit `tch1` wallet still works, and that a default `tchq1` wallet signs with the empty ML-DSA-44 context before height 160000 and with `TachyonCoin/tx/v6` after it. The pool tests cover payout address handling for both `tchq1` and `tch1`.

## Benchmark

`tachyoncoin-bench` times one inclusion of a signed one-transfer block: parse the block, execute its transaction, pay the coinbase, and compute the post-state root. Build it as Release. AddressSanitizer and libFuzzer are not part of this binary.

```bash
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release
cmake --build build-release --target tachyoncoin-bench -j
./build-release/tachyoncoin-bench
```

Run it from the repository root, or pass the input path as the first argument. It prints median and p99 over 3000 iterations, in microseconds.

- **cold** clears the signature cache before every iteration, so Ed25519 runs.
- **warm** verifies that transaction once, the way a preconfirmation does, and the timed inclusion finds the same `(tx hash, signature, pubkey)` and does not verify it again. A signature that has not been checked is never skipped.

The post-state root of the one-transfer sample is `cea762f96e84878388911f84fa3ad7357d56e193b06988afd9d429431d97b3b4`. The two-account root is `7fa5d0ad0dc1359a92373520cee61306a10ccad92184e92a587b7a2007f32ff8`. Parallel and sequential execution still match.

## Fuzzing

The `fuzz/` harnesses feed mutated bytes into deserialization and consensus. `-DTACHYON_FUZZ=ON` requires Clang and builds every fuzz target with `-fsanitize=fuzzer,address,undefined`.

```bash
sudo apt install -y llvm clang libclang-rt-dev
# Clang links against the libstdc++ of its default GCC. If linking fails
# with "cannot find -lstdc++", install that GCC too, for example g++-14.
./scripts/fuzz.sh fuzz_tx_deserialize 60
```

The script configures `build-fuzz/`, refreshes the seed corpus under `fuzz/corpus/<target>/`, and runs the target with `-max_total_time`, `-timeout=5` (hangs are crashes), and `-rss_limit_mb=2048`. Crashes are written to `fuzz/crashes/`. The dictionary is `fuzz/tachyoncoin.dict`.

Targets:

| Target | What it feeds |
| --- | --- |
| `fuzz_tx_deserialize` | L2 transaction bytes, then the signature and nonce checks |
| `fuzz_block_deserialize` | Proof-of-work block bytes, header checks, and the subsidy lookup |
| `fuzz_rpc_json` | JSON-RPC request bodies against an in-memory leader |
| `fuzz_merkle_proof` | Merkle branches, plus `prove` against a small state |
| `fuzz_tach_opreturn` | `TACH` anchor and deposit payloads, including inside a script |
| `fuzz_state_transition` | A sequence of transactions or one block, applied by the parallel executor and a sequential executor. It aborts if the state roots diverge, if minted TCH passes 30,000,000, or if a balance wraps |
| `fuzz_p2p_frame` | Plain and encrypted P2P frame headers, including oversized length prefixes, plus v4 `version` payloads |

Reproduce a saved crash with the same binary:

```bash
./build-fuzz/fuzz_tx_deserialize fuzz/crashes/fuzz_tx_deserialize-<sha>
```

## Limits

- Proofs are Ed25519 signatures over the batch statement. They are not zero-knowledge proofs.
- The bridge is a federation. Bitcoin does not enforce withdrawals. BitVM is future work.
- One leader orders transactions into blocks and, in this build, searches for the nonce. A follower re-executes, checks the proof of work, and follows the heavier chain. It does not produce blocks.
- A node with `mine = false` never mines on the slot thread. Empty-slot mining and mempool mining run only when `consensus.mine` or `--mine` is set, or when `tachyoncoin_generate` is called.
- Data availability is a directory of blobs on disk.
- The sparse Merkle root walks every occupied path. Empty subtrees are cached, and a second `root()` on an unchanged state is cached. A block that changes every leaf still hashes each of those paths. With SHA extensions one node hash is about 85 nanoseconds, and that is the floor for a small block. A successful Ed25519 check is remembered by transaction hash, signature, and public key. An unseen transaction is always checked.
- The local benchmark printed by the demo is an in-process timing on that machine. It is not a network throughput claim. The demo also prints the measured preconfirmation latency of the slots it actually produced.
- A crash after an anchor is broadcast and before the txid is stored can publish a second `OP_RETURN` for the same batch. The watcher keeps the one that is on the best chain.
- Signet and testnet are accepted configuration values. They were not part of the demo run.
