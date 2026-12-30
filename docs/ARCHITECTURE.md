# TachyonCoin architecture

The implementation is C++20. Build it with CMake; the dependencies and commands are in the README. LevelDB stores the chain. OpenSSL, libsodium, and libsecp256k1 provide the hashes and signatures.

TachyonCoin has two of its own layers, and Bitcoin is the external settlement chain.

The fast layer is a sequencer. It checks the transaction signature (ML-DSA-44 for new `tchq1` wallets, Ed25519 for legacy `tch1` wallets) and a nonce, executes the transaction, and returns a signed preconfirmation in about 400 ms. New wallets default to ML-DSA-44. Ed25519 remains valid. Sequencer, prover, and federation keys stay Ed25519. The durable layer is a proof-of-work chain. Each slot that contains transactions (and every slot, when mining is enabled) becomes a double-SHA256 block. The block pays the subsidy and the fees to the miner and commits the post-state root. Batches of those blocks are anchored to Bitcoin in an 80-byte `OP_RETURN` whose magic is `TACH`.

The native coin is TCH. Bridge deposits never mint TCH. They credit xSAT. Withdrawals burn xSAT. Fees are TCH.

## Issuance

The subsidy starts at exactly 50 TCH and halves by an integer right shift every 300,000 blocks. `30,000,000 / (2 × 300,000) = 50`, so an infinite exact geometric series would land on the cap. The right shift stops at 29,999,999.967 TCH. The gap is 0.033 TCH. At a 10-minute target, each era is about 5.70 years.

| Constant | Value |
| --- | --- |
| Cap | 30,000,000 TCH (`3,000,000,000,000,000` base units) |
| Initial subsidy | 50 TCH (`5,000,000,000` base units) |
| Halving interval | 300,000 blocks |
| Scheduled supply | 29,999,999.967 TCH (`2,999,999,996,700,000` base units) |
| Unissued gap | 0.033 TCH (`3,300,000` base units) |

Genesis allocations are zero unless configured. Any non-zero allocation counts toward `tch_minted` and the cap. The faucet spends the miner's TCH. Newly minted TCH in a block is `max(0, coinbase − fees)`. A coinbase above the scheduled subsidy plus fees is invalid, as is a mint that would pass the cap.

Cumulative supply below is the total after that era has produced all 300,000 blocks. The year is the start of the era at one block every 10 minutes.

| Era | First block | Reward (TCH) | Cumulative (TCH) | Approx. year |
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

Tests use the same right-shift function with a short interval (10 blocks in the demo). The easy proof-of-work limit is `0x207fffff`. Mainnet uses `0x1e0ffff0`.

## Proof of work

The header is 184 bytes: version, chain-id hash, parent, transaction root, state root, miner pubkey, coinbase, time, compact bits, and nonce. The block id is the double SHA-256 of that header at every height. Before height 14700 that digest is the proof of work. From height 14700 the proof of work is RandomX of the header, keyed by an ancestor block id on a 2048-block epoch with a 64-block lag. The digest is compared to the compact target as a little-endian integer, the same comparison Bitcoin uses. At activation the difficulty resets for CPU RandomX hash rates. Height 14700 is mid-window, so the retarget at 16128 uses only the RandomX blocks mined since 14700.

From `dag_activation_height` (default 14700) the chain is a GHOSTDAG BlockDAG with a 1-second target and a per-block LWMA difficulty window. Blue blocks mint `subsidy / 600`; red blocks mint nothing. The 30,000,000 TCH cap is unchanged. GHOSTDAG data is persisted in LevelDB and reloaded on restart. Single-parent blocks skip the genesis past walk; multi-parent mergesets use cached inclusive-past sets and stay bit-for-bit identical to a full `dag_past` walk.

Every 2016 blocks the target is adjusted toward a 600-second spacing. The measured timespan is clamped to a factor of four in either direction, and the result is clamped to the proof-of-work limit. Work per block is approximately `2^256 / (target + 1)`. The canonical chain is the most cumulative work. A heavier fork replaces the tip and state is rolled back with per-block undo logs, falling back to genesis replay only when an ancient block has no stored undo entry.

Genesis carries the sequencer's signature and the height-0 subsidy. Later blocks are checked on proof of work, the expected bits, execution, and the coinbase. The leader mines only when `consensus.mine` or `--mine` is set, or when `tachyoncoin_generate` is called. `mine = false` never hashes a block on the slot thread, even if the mempool is not empty. Mining pauses while the lower-median height of ready peers is more than 2 above this node and connectable blocks are still arriving. On mainnet, a node with peer-to-peer enabled also pauses when it has 0 ready peers, unless `allow_isolated_mining = true`. Regtest and testnet still allow isolated mining. A single forked or lying peer cannot raise that median, and a higher claim that never delivers connectable blocks stops pausing mining after 120 seconds. Only a peer-delivered block that advances the tip refreshes that stall clock: locally mined or pool-submitted blocks do not, so a stalled claim cannot re-pause `getBlockTemplate` after every accepted template. Advertised heights from orphan or invalid blocks are ignored. `tachyoncoin_getNetworkInfo` is read-only and does not change that stall latch.

## State

An account is a TCH balance, an xSAT balance, and a nonce. The state root is a 256-level sparse Merkle tree. The key is the 32-byte account id. The leaf is:

```text
SHA-256("TACH.leaf.v2" || address || tch_balance_le || xsat_le || nonce_le)
```

Empty subtrees use a precomputed default. An internal node is `SHA-256("TACH.node.v1" || left || right)`. A synthetic leaf commits the set of credited deposit txids and `tch_minted`, under domain `TACH.deposits.v2`. Its key is not a valid Ed25519 point, so it cannot be a user account.

A Merkle proof is one sibling per level and includes the xSAT balance. The wallet recomputes the root from the leaf and checks that root against the anchor payload.

## Execution

A slot is `slot_ms` long (400 ms unless configured otherwise). When `consensus.mine` is set, the leader drains the mempool once per slot and mines one block, including an empty coinbase block if the mempool is empty. When `mine = false`, mempool transactions stay pending until `tachyoncoin_generate`.

Each transaction declares a sorted lock set. A transfer must lock the sender and the receiver. The scheduler packs transactions whose locks do not overlap and whose nonce is the next nonce for that sender into a wave, ordered by transaction hash. Waves run one after another. Inside a wave the writes are disjoint, so the execution reads the pre-wave state and merges the results. Fees are subtracted from the payers and are not credited inside execution. The coinbase pays them to the miner once, which keeps the parallel result identical to a sequential pass.

A TCH transfer moves the TCH balance and pays the fee from that balance. An xSAT transfer moves xSAT and pays the fee from the TCH balance. A deposit credits xSAT only. A withdrawal burns xSAT and pays the TCH fee. The block stores the wave count. A follower re-executes and rejects the block if the wave count, the state root, the proof of work, or the coinbase does not match.

## Fees and anchoring

See the README for the numeric assumptions. The consensus fee, always in TCH, is:

```text
execution_fee + ceil(anchor_vbytes * sat_per_vb / spread_txs)
```

`spread_txs` is the target batch, default 4096. The default quote is 4 base units, under one cent at the documented Bitcoin fee rates and prices. Sealing uses `batch.max_txs`, `batch.max_blocks`, and `batch.max_interval_ms`. The quote does not change if a trigger fires early. The anchor wallet subsidizes the difference.

The batch hash commits to the previous root, the new root, the transaction Merkle root, and the SHA-256 of the data-availability blob. The blob is the ordered transaction hashes, the account snapshot (TCH, xSAT, nonce), and `tch_minted`. The mock prover signs SHA-256 of `prev_root || new_root || batch_hash || da_commitment`. `Prover::prove` and `Prover::verify` are the only operations a real proving system has to replace.

The anchor transaction pays for itself from the anchor wallet and carries the 80-byte payload documented in the README. Confirmations are read from Bitcoin Core. A negative confirmation count, or a transaction that disappears after it was broadcast, drops the batch back to proven and the leader publishes a new anchor. Finalized means at least `finality_confirmations` blocks on the best chain.

## Nodes

P2P protocol v4 adds optional session encryption on top of the v3 relay. After `version`, two nodes that both offer encryption run X25519 and ML-KEM-768, derive directional ChaCha20-Poly1305 keys from both shared secrets and a transcript that includes the advertised `version` bytes, and then encrypt every later frame. `p2p_encryption = prefer` keeps plaintext fallback for v3 peers. The change is not a consensus rule.

The leader holds the sequencer, prover, and federation secrets. It writes blocks, batches, and the mempool to LevelDB. On startup it loads the newest valid state snapshot when one is present, then replays only the tail. If the snapshot is missing or corrupt, it falls back to a full genesis replay. Either path checks stored state roots and restores the same GHOSTDAG metadata, selected chain, and account state. RPC port 9732 is bound only after that bootstrap finishes, so clients are refused instead of queued while the node is still loading. Periodic snapshots are written every 1000 blocks and on a clean stop.

The follower has the same genesis block and the same public keys. It pulls blocks and batches over the leader's JSON-RPC, checks proof of work, re-executes every block, and checks every proof. With Bitcoin RPC configured, it also refuses a deposit credit unless Core shows the payment, the `TACH` deposit marker, and enough confirmations.

JSON-RPC methods are named `tachyoncoin_*`. They include chain head, block, transaction, account, fee schedule, send, faucet, batch, Merkle proof, bridge info, withdrawal, `tachyoncoin_getsupply`, `tachyoncoin_getmininginfo`, and `tachyoncoin_generate`.

Phase 3 activates at height 14700, the same fork block as Phase 2, unless `consensus.stark_activation_height` overrides it. After that height the node accepts `TACH.tx.v5` transactions for rollup registration, STARK-verified batch root updates, rollup deposits and proof-checked withdrawals, and the optional shielded pool. The verifier is a hash-based STARK over the Goldilocks field with SHA-256 Merkle commitments and FRI. Shielded notes, rollup escrow, and nullifiers are committed in the state root, so a restart replays them from LevelDB blocks. Read methods include `tachyoncoin_getStarkStatus`, `tachyoncoin_getRollup`, `tachyoncoin_listRollups`, `tachyoncoin_getShieldedPool`, `tachyoncoin_checkNullifier`, and `tachyoncoin_verifyStarkProof`.

A later consensus upgrade is gated by `kStarkPiMldsaCtxActivationHeight` (**160000**) and `consensus.stark_pi_mldsa_ctx_activation_height`. Before that height, STARK public inputs and ML-DSA-44 signatures stay byte-for-byte identical to the current chain: `hash_to_field` still truncates 32-byte hashes to the first 8 bytes, and ML-DSA uses an empty FIPS 204 context. From that height, rollup roots, DA commitments, and receivers are bound as four Goldilocks limbs, `RollupBatch` and `RollupWithdraw` also bind `rollup_id`, public inputs carry rule version 2 next to the AIR type, and ML-DSA-44 transaction signatures must use context `TachyonCoin/tx/v6`. Historical blocks keep verifying under the old rules. The signing context is selected by block height, so exactly one context is ever valid at any given height; nodes never try multiple contexts. Binding strength of the old truncated map is in [STARK_HASH_BINDING.md](STARK_HASH_BINDING.md). Pure ML-DSA versus HashML-DSA is in [MLDSA_SIGNING.md](MLDSA_SIGNING.md). Checkpoint, snapshot, and genesis-replay trust is in [SYNC_TRUST.md](SYNC_TRUST.md).

When the tip changes, the mempool re-checks pending transactions against the next block: the ML-DSA context and STARK public-input version v1 or v2. Transactions that fail are evicted and the reason is logged. The same re-check runs for transactions that return to the mempool after a reorg. A transaction signed with the empty context and still pending at block 160000 is rejected and must be signed again. Users must update wallets and nodes before block 160000.

`tachyoncoin_getStarkStatus` keeps `stark_pi_mldsa_ctx_active` and `stark_public_input_rule` as tip-based fields so existing clients stay compatible. It also reports the next block in `stark_pi_mldsa_ctx_next_active`, `stark_public_input_rule_next`, and `pq_sig_ctx`, matching `stark_pi_mldsa_ctx_next_active` on `tachyoncoin_getChainHead`. At tip 159999 the next-block fields already describe block 160000.

Mempool admission may refuse or defer a STARK verification when a configurable proof-size cap or per-window verification budget is exhausted. Those limits are policy only. Block validation still verifies every proof in full. Defaults are `mempool.max_stark_proof_bytes = 786432`, `stark_verify_global_budget = 32`, `stark_verify_peer_budget = 8`, `stark_verify_local_reserve = 8`, and `stark_verify_window_ms = 1000`. The tip-change re-check uses the same proof-size cap and verification budget.

## Bridge

Deposits lock satoshis in a 2-of-3 P2SH multisig and name the recipient in a version `0x02` payload. After N confirmations the leader includes a deposit transaction signed by the federation Ed25519 key. The credit is xSAT, one base unit per satoshi. The follower checks the Bitcoin transaction before accepting that block.

A withdrawal burns xSAT and names a Bitcoin address. After the batch that contains the burn is finalized, the node signs a payout with two of the three federation keys. The user receives the burned amount minus the configured miner fee. Change goes back to the bridge. The TCH fee on the withdrawal was already paid in the coinbase.

This is operator custody. Bitcoin consensus does not know what an xSAT balance is. BitVM is not implemented.

If a deposit that was already credited disappears from the Bitcoin best chain, the bridge pauses and stops paying withdrawals. TachyonCoin does not silently claw the xSAT back, because the user may already have spent it.
