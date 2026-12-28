TachyonCoin Whitepaper v0.5

# TachyonCoin: a simple proof-of-work layer 1 for everyday payments

Tachyon Coin contributors · December 13, 2026 · revised as version 0.2 · describes the software at source commit `1537b99` · updated December 14, 2026 for the network upgrade at block 6,048 and the new node networking · updated December 18, 2026 for post-quantum vaults (`TACH.tx.v3`, block 12,300) and native covenants, tokens and the built-in DEX (`TACH.tx.v4`, block 12,300), source commit `4d4d1b5` · updated December 19, 2026 as version 0.4 for the core upgrades merged in source commit `3c4ac4a`: undo-log reorganizations and P2P v3 compact blocks (Phase 1, active once nodes update), and RandomX proof of work with a dynamic fee market, native zk-STARK rollups with an optional shielded pool, and the 1-second GHOSTDAG BlockDAG (Phases 2–4, activating together at block 14,700) · updated December 20, 2026 (still version 0.4) to record that the block 14,700 upgrades are now active on mainnet and that the mining package on this site includes them (source commit `f8b2e51`, which adds the pull requests #7 to #10: RandomX difficulty calibration, node stability fixes and the new primary seed address). No other rule or parameter in this paper was changed. · updated December 25, 2026 as version 0.5 to describe the IONOS public seed peers (`67.217.243.187:9733` and `67.217.243.187:9743`), the pool-mining RPCs `tachyoncoin_getBlockTemplate` and `tachyoncoin_submitBlock`, the zero-sync Stratum mining pool, the exact proof-of-work preimage (184 or 216 bytes, 4-byte little-endian nonce at offset 180), the 400 ms node slot, and 2-of-3 Shamir recovery in the browser wallet. No consensus rule or parameter was changed in this revision. updated December 27, 2026 (still version 0.5) to record that newly created wallets default to ML-DSA-44 (`tchq1`) while legacy Ed25519 (`tch1`) wallets remain valid. This wallet-default change does not alter consensus. · updated December 27, 2026 to describe optional P2P v4 session encryption (X25519 + ML-KEM-768, then ChaCha20-Poly1305). That change is a relay upgrade: upgraded nodes encrypt to each other and still sync with older plaintext nodes. Download PDF · Start mining

Read this first TachyonCoin (TCH) is new, experimental and unaudited software. This document describes how the code works today and what the contributors hope to build. It is not an offer, not investment advice, and makes no promise about the future use or value of TCH. Do not put in anything you cannot afford to lose. Every number below was checked against the source code; Appendix A says where.

Abstract

What we are not

Where the network stands today

1 Motivation

2 Design overview

Comparison with earlier proof-of-work chains

Post-quantum vaults

Native covenants

Native tokens and DEX

zk-STARK rollups

Shielded pool

3 Consensus and proof of work

4 Supply and issuance

5 Accounts, transactions and fees

6 Network

7 Wallet

8 Security and known limitations

9 Roadmap

10 Getting started: mining

10.1 Pool mining and solo mining

Appendix A: parameters and where to verify them

## Abstract

TachyonCoin is a simple proof-of-work coin designed for everyday payments. It keeps a no-premine, fixed-supply design, and uses an account model, a browser wallet, and very low fees so normal people can actually use it.

TachyonCoin is a proof-of-work blockchain with a native coin, TCH. There was no premine: the genesis block creates zero coins, and every TCH in existence is issued by the block subsidy, which starts at 50 TCH, halves every 300,000 blocks and stops at a hard cap of 30,000,000 TCH. Before block 14,700, blocks were found with double SHA-256 at a target spacing of ten minutes, with difficulty retargeted every 2,016 blocks. From block 14,700, which mainnet has passed, three upgrades have been active together: proof of work is RandomX, a CPU-oriented algorithm, with a dynamic fee market; a native hash-based zk-STARK verifier adds rollups and an optional shielded pool; and the chain is a 1-second GHOSTDAG BlockDAG in which each blue block pays 0.08333333 TCH, so that about 50 TCH is still issued every ten minutes and the 30,000,000 TCH hard cap is unchanged. A separate upgrade, undo-log reorganizations and P2P v3 compact-block relay, is in the node code and does not change consensus rules. New wallets default to NIST FIPS 204 ML-DSA-44 keys and `tchq1` addresses. Legacy Ed25519 keys and `tch1` addresses remain valid. A node can acknowledge a submitted transaction quickly with a soft receipt, while the durable record is the proof-of-work chain. Anyone can mine with a computer and a free wallet address.

Current limitations, stated up front. The network is early and small. Transaction relay with retries, peer discovery and better reorganization handling are built and are rolling out in node updates, but not every node has updated yet, so a payment can still stay on one node. The block 14,700 upgrades are now active on mainnet and the mining package offered on this site includes them; a node or miner still running software from before the upgrade cannot follow the chain past block 14,700. There is one main public seed node, run on a cloud server, with a contributor-run backup seed, and the total hash rate is small. Details are in Where the network stands today and section 6.3. This paper explains the rules, the current state of the network, its limits, and how to take part.

## What we are not

- Not a replacement for established proof-of-work money. TachyonCoin is not trying to replace the most established proof-of-work chains as a store of value. Those networks have far more hash rate, more independent nodes and a much longer history. TachyonCoin does not claim higher security or better decentralization than they do.
- An experimental, payment-focused chain. TachyonCoin is experimental software, aimed at simple, cheap everyday payments. It is new, small and has not had an independent security review.
- Not instant finality. Soft receipts make a payment feel fast, but they are not the same as confirmed blocks. Confirmation comes from proof-of-work blocks.
- Not an investment product. Nothing here is an offer or a promise about the use or value of TCH.

## Where the network stands today

So that readers see the limits before the design, here is the state of mainnet as of December 25, 2026:

- Transaction relay is built, and rolling out. The new node code announces transactions to peers, retries a fetch from another peer if one does not answer, and re-announces transactions with backoff. It is rolling out in node updates; not every node has updated yet, and nodes on the older code still pass a transaction only to peers connected at that moment. Until most nodes run the new code, a payment can still stay on one node.
- Public seed peers. New nodes find the chain through two public seed peers on an IONOS server, `67.217.243.187:9733` and `67.217.243.187:9743`. If both are offline, new miners cannot find the network. Peer discovery is built and rolling out in node updates: nodes learn other peers from the ones they meet and remember them in `~/.tachyoncoin/peers.json`. Both seed peers run on the same IONOS server, and more independent seeds need other people to run always-on nodes.
- Small hash rate. Few miners secure the chain so far, and the difficulty is still low compared with established proof-of-work chains. Recent blocks are easier to rewrite than on a large network.
- Early-miner advantage. Difficulty started very low, so miners who were early hold a larger share of the coins issued so far. See section 4.
- Reorganizations. Reorg handling has been hardened (atomic switching, a depth limit). The new node code returns transactions left behind on an abandoned branch to the pool and rebroadcasts them; this is rolling out in node updates, and nodes that have not updated do not do it.
- Activated upgrades. Post-quantum vaults (`TACH.tx.v3`, `tchq1`), together with native covenants, native tokens and the built-in DEX (`TACH.tx.v4`), activated at block 12,300 and are active on mainnet. Before that height, nodes rejected the new transaction types.
- Core upgrades active on mainnet. Four upgrades were merged to the main source branch (commit `3c4ac4a`) on December 19, 2026. Phase 1, undo-log reorganizations and persistent P2P v3 sessions with compact blocks, changes no consensus rule and applies as soon as a node runs the new code. Phases 2, 3 and 4 change consensus rules and activated together at mainnet block 14,700: RandomX proof of work and a dynamic fee market (Phase 2), a native zk-STARK verifier with rollups and an optional shielded pool (Phase 3), and a 1-second GHOSTDAG BlockDAG with scaled emission (Phase 4). Before block 14,700 the chain used double SHA-256, ten-minute target spacing and 50 TCH per block. On December 20, 2026 the public gateway reported mainnet at height 19,753 with the RandomX, zk-STARK and BlockDAG upgrades all active. The mining package on the Mine page includes these upgrades: it is built from source commit `f8b2e51`, which adds the node stability fixes in pull requests #8 and #10 and the new primary seed address in pull request #9. Pull request #7 recalibrated the RandomX start difficulty and floor for one-second CPU mining (Appendix A); the values in this paper are the recalibrated ones. This paper describes the source code. It does not report measurements of mainnet behaviour after activation, such as block rate, hash rate or the share of red blocks.
- Network upgrade. The upgrade rules (median-time and future-time limits on block timestamps, a time-warp limit, no duplicate transactions in a block, and a transaction root bound to the block header) have been active since block 6,048 (December 13, 2026, 11:26 PM ET). A miner package built with the wrong activation height stops syncing at block 6,047; the current package on the Mine page follows the chain correctly.
- Explorer. A public block explorer is live at tachyoncoin-explorer.vercel.app.
- Pool mining. A zero-sync Stratum mining pool runs on the IONOS server at `67.217.243.187:3333`, with a live dashboard at tachyon-coin.com/pool. Pool miners use the standalone `tachyoncoin-pool-miner` and do not download the chain. The pool gets work from a local node through `tachyoncoin_getBlockTemplate` and returns found blocks with `tachyoncoin_submitBlock` (section 10.1).

## 1 Motivation

Most people who hear about digital money never touch the part that makes it work. We wanted a coin that a curious person with an ordinary laptop can understand end to end: a short rulebook, a fixed and published supply, no insiders holding a hidden allocation, and a wallet that opens in a browser. TachyonCoin keeps the parts of proof-of-work that are easy to reason about (work decides the canonical chain, issuance is a public schedule) and adds two conveniences: account balances instead of coin outputs, and fast soft receipts so that a payment feels immediate while it waits for confirmations.

The goals, in order of priority: honesty about what the software does and does not do; simplicity of the rules; open participation in mining; and self-custody of funds.

## 2 Design overview

A TachyonCoin node keeps a list of accounts (balance and nonce), a pool of waiting transactions, and a chain of blocks. Each block commits to the account state after it with a Merkle root, and pays the block subsidy plus the block's fees to the miner. Whichever valid chain has the most accumulated work is the canonical chain. From block 14,700 the same idea applies to a BlockDAG: a block may name up to ten parents, GHOSTDAG picks one selected chain through the graph, and the selected chain with the most blue work wins (section 3.4).

| Item | Value |
| --- | --- |
| Coin / unit | TCH; 1 TCH = 100,000,000 base units |
| Chain id / network name | `tachyoncoin` / mainnet |
| Proof of work | double SHA-256 over a 184-byte header until block 14,699; RandomX v1.2.1 from block 14,700 |
| Target block spacing | 600 seconds (10 minutes) until block 14,699; 1 second per BlockDAG block from block 14,700 |
| Difficulty retarget | every 2,016 blocks, change clamped to 4× either way, until block 14,699; from block 14,700 a 144-block LWMA adjustment on every block of the selected-parent chain |
| Starting difficulty | compact bits `0x1e0ffff0` in the genesis block and as the compiled-in limit (about 1.05 million hashes per block) |
| Block subsidy | 50 TCH per block until block 14,699; from block 14,700, 0.08333333 TCH (8,333,333 base units) per blue BlockDAG block and 0 for red blocks. Halved (integer shift) every 300,000 subsidy steps |
| Maximum supply | 30,000,000 TCH (hard cap in consensus code) |
| Premine | none; genesis coinbase is zero |
| Signatures / addresses | New wallets: ML-DSA-44 / `tchq1`. Legacy wallets: Ed25519 / `tch1`. Both remain consensus-valid after block 12,300 |
| Minimum fee | 4 base units = 0.00000004 TCH per transaction; from block 14,700 this is the base of an adaptive fee floor that rises when blocks stay full |
| Block size | from block 14,700, at most 1,000,000 weight units and 1,048,576 bytes per block |
| Ports | P2P 9733 · node RPC 9732 (local only) · wallet gateway 9734 · miner screen 8080 |

Two features of the implementation are worth stating plainly. First, a node runs in a mode called leader: it holds local keys, accepts transactions into its own pool, and returns signed receipts. After the genesis block, those keys carry no consensus power: block validity depends only on proof of work, the expected difficulty, correct execution of transactions, and the coinbase rule. Second, the code contains optional machinery to anchor batch commitments to an outside settlement system and to credit a bridged asset. Both are switched off on mainnet and are not part of the network's rules; this paper does not rely on them.

## Comparison with earlier proof-of-work chains

A factual side-by-side. Both are proof-of-work chains with no premine and a fixed supply. The rows describe differences, not rankings; TachyonCoin is much younger and smaller, and this table does not claim it is more secure or more decentralized than those chains.

| | TachyonCoin (TCH) | Earlier proof-of-work chain |
| --- | --- | --- |
| Target block time | 10 minutes until block 14,699 (early blocks arrived much faster; see section 4); 1 second on a BlockDAG from block 14,700 | 10 minutes |
| Maximum supply | 30,000,000 TCH | 21,000,000 coins |
| Initial block reward / halving | 50 TCH, halving every 300,000 blocks | 50 coins, halving every 210,000 blocks |
| Premine | None; genesis creates zero coins. Difficulty started very low, which gave early miners an advantage (section 4) | None |
| Proof of work | Double SHA-256 until block 14,699; RandomX, designed for general-purpose CPUs, from block 14,700 | Double SHA-256 |
| Difficulty adjustment | Every 2,016 blocks, change limited to 4× either way, until block 14,699; a 144-block LWMA on every block from block 14,700 | Every 2,016 blocks, change limited to 4× either way |
| Ledger model | Accounts with balances and nonces | Unspent transaction outputs (UTXO) |
| Address type | `tch1` followed by the 64-hex-character public key and an 8-character checksum (76 characters) | Several address formats, depending on the wallet and output type |
| Fee model | Fee chosen by the sender, at least 0.00000004 TCH per transaction; from block 14,700 the minimum rises with sustained congestion. Fees go to the miner | Fee market priced per virtual byte (sat/vB); fees go to the miner |
| Wallet accessibility | A self-custodial browser wallet (installable web app); the node and miner run from a downloadable package | Many wallets: desktop, mobile, hardware and web wallets |
| Fast payment feedback | Soft receipts: the receiving node reports a payment before it is in a block. Not finality | Unconfirmed transactions can be seen in the mempool; zero-confirmation payments carry risk |
| Network today | Early: two public seed peers on one IONOS server, relay with retries built and rolling out, small hash rate | Large, long-running network with many independent nodes and miners |

## 3 Consensus and proof of work

### 3.1 Block header

The proof-of-work header is exactly 184 bytes. All integers are little-endian.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | version (1) |
| 4 | 32 | chain id hash (SHA-256 of the string `tachyoncoin`) |
| 36 | 32 | parent block hash |
| 68 | 32 | transaction Merkle root |
| 100 | 32 | state root (account Merkle tree after this block) |
| 132 | 32 | miner public key (receives the coinbase) |
| 164 | 8 | coinbase amount (base units) |
| 172 | 4 | timestamp (seconds) |
| 176 | 4 | compact difficulty bits |
| 180 | 4 | nonce (`uint32_t`, little-endian) |

Blocks are serialized with a format tag. `TACH.block.v2` is the original format. `TACH.block.v3` adds a coinbase message. `TACH.block.v4`, used from block 14,700, adds a millisecond timestamp and a list of 1 to 10 parent hashes, so a block can extend several tips of the BlockDAG at once. The first parent in that list is also written in the 184-byte header's parent field.

The block id is `SHA256(SHA256(header))`. The proof-of-work preimage is the serialized header that is hashed. Before block 14,700 it is the 184-byte header. For `TACH.block.v4` blocks (BlockDAG, from block 14,700) the preimage is 216 bytes: the 184-byte header followed by a 32-byte commitment to the full parent list (`dag_parents_commitment`), so every parent is bound to the block id. In both cases the nonce is the 4-byte little-endian `uint32_t` at offset 180; mining changes only those four bytes (and, when needed, the timestamp). A block meets the target when its 32-byte digest, read as a little-endian number, is not greater than the target expanded from the compact bits. This is why valid block ids written out in hex tend to end in zeros. From block 14,700 the block id is still this double SHA-256 digest, but the proof of work is checked differently: the node computes the RandomX hash of the same input and compares that hash with the target.

### 3.2 Validity

A node accepts a block only if: it extends a known parent at height + 1; its chain id matches; its bits equal the difficulty the retarget rule requires at that height; its header meets the target; its transaction Merkle root matches; executing its transactions on the parent state gives the stated wave count and state root; and its coinbase is no larger than the scheduled subsidy plus the fees of the block, without pushing total issuance past the cap.

From block 14,700 the same checks apply with these changes. Proof of work is RandomX with the key for that height. The block must stay within 1,000,000 weight units (serialized transaction bytes, with ML-DSA-44 keys and signatures counted in full) and 1,048,576 bytes. Each transaction must pay at least the current dynamic fee floor. A `TACH.block.v4` block must list between 1 and 10 known parents, and its state is computed on top of the state left by its GHOSTDAG mergeset, executed in a deterministic order. The coinbase limit uses the DAG subsidy: the scheduled subsidy divided by 600 for a blue block, and zero for a red block (section 4).

### 3.3 Difficulty retarget

Every 2,016 blocks the target is multiplied by (actual time of the previous 2,016-block window) / (2,016 × 600 s). The measured time is clamped to between one quarter and four times the intended time, and the new target may never be easier than the proof-of-work limit. The compiled-in limit is `0x1e0ffff0`, but the configuration template shipped in the mining package sets `pow_limit_bits = 503382000` (`0x1e00fff0`, 16 times harder), and the node uses the configured value (`src/node.cpp`, config loading). Every node must use the same value before block 2,016, or they would disagree on the first retarget; see the limitations in section 8. At the start the limit is deliberately about 4,096 times easier than the well-known `0x1d00ffff` level, so that a handful of ordinary CPUs can produce the first 2,016 blocks; after that, difficulty follows total hash rate, by at most a factor of four per window.

At block 14,700. RandomX produces hashes much more slowly than double SHA-256, so difficulty is reset at the activation height to compact bits `0x1f035555` on mainnet. Because Phases 2 and 4 activate at the same height, the BlockDAG rule then applies: at block 14,700 itself the target is made 600 times easier than that reset value, so that a network finding one block every ten minutes would find about one BlockDAG block per second. From block 14,701, difficulty is adjusted on every block by a linear weighted moving average (LWMA) over the last 144 blocks of the selected-parent chain, aiming at 1,000 milliseconds per block. In the LWMA, solve times and the change per block are clamped (a solve-time step is limited to between 1 and 6,000 milliseconds), so one very fast block or one long stall cannot swing the difficulty wildly. The 2,016-block retarget described above no longer runs after activation. The RandomX proof-of-work limit on mainnet is `0x200fffff`.

RandomX keys change every 2,048 blocks, with a lag of 64 blocks. The key for a height is the block id of the ancestor at the seed height, following the selected-parent chain. Verification defaults to RandomX light mode, which needs a cache of about 256 MB; mining can use fast mode, which builds a dataset of about 2 GB and hashes faster.

### 3.4 Choosing the chain, and reorganizations

Each block adds work of about 2<sup>256</sup> / (target + 1). The canonical chain is the valid chain with the largest cumulative work. If a heavier branch appears, the node switches to it. In the earlier code the node rebuilt state by replaying from genesis along the new branch. The Phase 1 code instead keeps an undo log for each block and rolls the old branch back block by block (below). Transactions that were only in the abandoned branch are returned to the pool and rebroadcast by updated nodes; nodes that have not updated do not do this, so a wallet may need to resend a payment after a deep reorganization on a network with older nodes. Mined coins on an abandoned branch disappear with it.

### 3.4.1 Undo-log reorganizations (Phase 1)

Phase 1 was merged in pull request #5 (commit `56c64a1`). It is a node change, not a consensus change: it does not alter which blocks are valid, so nodes can adopt it without a fork.

When a block is applied, the node records a compact undo record, format `TACH.undo.v1`, stored in LevelDB under the key `u:` followed by the block hash. The record keeps the previous values, and whether they existed, for everything the block changed: accounts, deposit records, covenants, tokens and token balances, DEX pools and liquidity balances, STARK rollup instances, the shielded pool's commitments and nullifiers, the fee floor, block weight, DAG tips, and counters such as minted and burned supply. To undo a block, the node writes those previous values back.

A reorganization of k blocks then costs work proportional to the blocks disconnected and reconnected, O(k), instead of replaying the whole chain from genesis. If any block on the old branch has no undo record, for example a block stored by older software, the node falls back to rebuilding the selected chain the old way. After an undo-based switch the node checks that the resulting state root matches the new tip, and rejects the switch if it does not. The depth limit on reorganizations (100 blocks once synced) still applies.

### 3.4.2 GHOSTDAG ordering (Phase 4, from block 14,700)

Phase 4 was merged in pull request #4 (commit `57a4cb4`). From block 14,700 the network targets one block per second. The node builds block templates in 400 ms slots (the configuration value `slot_ms = 400`): at most one template is produced per slot, so templates can be refreshed faster than the one-second target. With ten-minute blocks, two miners rarely find blocks at the same time; at one block per second, honest miners regularly produce blocks in parallel, and a single chain would discard most of them. A BlockDAG keeps them.

- Several parents. A `TACH.block.v4` block names 1 to 10 parents: the tips it saw when it was mined.
- GHOSTDAG with k = 18. For each block the node chooses a selected parent, the parent whose past has the most blue work, and follows selected parents back to form the selected-parent chain. It then colours the block's mergeset, the blocks in its past that are not in its selected parent's past. A mergeset block is blue if it is well connected with the other blue blocks, within the bound k = 18 on blocks in its anticone; otherwise it is red. Each block records its blue score and blue work. This is the GHOSTDAG rule from the PHANTOM/GHOSTDAG papers.
- One order for everyone. The node builds a deterministic order of all blocks: it walks the selected-parent chain and, at each block, inserts that block's mergeset in GHOSTDAG order. Every node that sees the same DAG computes the same order.
- Executing the mergeset. Transactions are executed in that order. A transaction that already appeared in an earlier block of the order is skipped as a duplicate, and a transaction that conflicts with one already executed, such as a second spend with the same sender and nonce, is rejected. Blue blocks can earn the scaled subsidy; red blocks earn no subsidy, although their valid transactions are still executed and their fees still count.
- Choosing between DAGs. The selected tip is the one with the most blue work. DAG metadata (selected parent, blue score, blue work, mergeset colours and parents) is stored in LevelDB, and undo records cover DAG metadata as well.
- Limits. A mergeset is limited to 512 blocks.

### 3.5 Genesis

The mainnet genesis block is 287 bytes and is compiled into the node, together with a checkpoint on its hash. A later hard-coded checkpoint fixes mainnet block 5,094. The upgrade rules described below, at height `kFork1Height = 6048`, have been active since block 6,048. Its message is `Tachyoncoin genesis`, its timestamp is 2026-11-27 00:00:00 UTC, its bits are `0x1e0ffff0` (nonce 596265), and its coinbase is zero. A node refuses any other height-0 block.

genesis block id: 4ac52e650ea41f2fbaf445d30bb58dfd1bff2a3bdc7938333861f1e442000000

## 4 Supply and issuance

The subsidy at height h is `5,000,000,000 >> floor(h / 300,000)` base units, i.e. 50 TCH shifted right by one bit per era. Because 30,000,000 / (2 × 300,000) = 50, an exact geometric series would reach the cap; integer shifting stops slightly short. The scheduled total is 29,999,999.967 TCH (2,999,999,996,700,000 base units), leaving 0.033 TCH that will never be issued. At ten minutes per block an era lasts about 5.70 years. From block 14,700 the subsidy is scaled down, but the schedule itself does not change, as explained below.

| Era | First block | Reward (TCH) | Cumulative supply (TCH) | Approx. year |
| --- | --- | --- | --- | --- |
| 0 | 0 | 50 | 15,000,000 | 0.0 |
| 1 | 300,000 | 25 | 22,500,000 | 5.7 |
| 2 | 600,000 | 12.5 | 26,250,000 | 11.4 |
| 3 | 900,000 | 6.25 | 28,125,000 | 17.1 |
| 4 | 1,200,000 | 3.125 | 29,062,500 | 22.8 |
| 5 | 1,500,000 | 1.5625 | 29,531,250 | 28.5 |
| … | … | … | … | … |
| 32 | 9,600,000 | 0.00000001 | 29,999,999.967 | 182.5 |

### 4.2 Issuance from block 14,700

From block 14,700 blocks arrive about once a second, so paying 50 TCH per block would empty the schedule about 600 times faster. Instead, the subsidy is divided by 600:

- The era is chosen from the block's blue score. The mapped height is `14,700 + floor((blue_score − 14,700) / 600)`, and the era subsidy is the scheduled subsidy at that mapped height.
- A blue block pays that era subsidy divided by 600, rounded down to whole base units. In the first era this is `5,000,000,000 / 600 = 8,333,333` base units, or 0.08333333 TCH.
- A red block pays no subsidy.

Six hundred blue blocks, about ten minutes at the one-second target, therefore mint 600 × 8,333,333 = 4,999,999,800 base units, or 49.999998 TCH: the same pace as 50 TCH per ten minutes, a few base units lower because of rounding down. Because the era follows the blue score divided by 600, halvings keep the same timing as before. The hard cap of 30,000,000 TCH is unchanged and still enforced on every block, and there is no tail emission. The table above still describes issuance; after block 14,700 its "first block" column is read as the mapped height.

The "year" column assumes blocks arrive exactly every ten minutes (or, after block 14,700, 600 blue blocks every ten minutes); real timing depends on hash rate. Rules that matter for trust: genesis allocations must be zero on mainnet (a node refuses to start otherwise); fees are recycled to the miner and never create new coins (new supply per block is the coinbase minus fees, never negative); a coinbase above subsidy plus fees is invalid; and any block that would push issuance past 30,000,000 TCH is invalid. The node reports issuance through its `getsupply` call.

What "no premine" does and does not mean No coins existed at genesis and no allocation can be added without changing the genesis block, which would create a different chain. It does not mean every participant started at the same moment: blocks mined before other people join are mined by whoever runs a node first, at the lowest difficulty. The whole history is public and verifiable by any node.

### 4.1 The early-miner advantage

This is stated plainly so that it cannot later look like a hidden premine. There was no premine, but there is an early-miner advantage, and it comes from the starting difficulty.

Difficulty started very low on purpose, so that a few ordinary computers could produce the first blocks. At the starting difficulty a block takes about 1.05 million hashes on average. Because blocks then arrived much faster than the ten-minute target, each retarget raised difficulty, by up to four times:

| Blocks | Difficulty bits | Compared with the start | Average time per block in the window |
| --- | --- | --- | --- |
| 1 – 2,015 | `0x1e0ffff0` | 1× (starting difficulty) | about 1.1 seconds |
| 2,016 – 4,031 | `0x1e00fff0` | 16× harder | about 8.9 seconds |
| 4,032 – 6,047 | `0x1d3ffc00` | 64× harder | — |
| 6,048 onward | `0x1d0fff00` | 256× harder | about 35 seconds (average over blocks 4,032 – 6,058, two difficulty windows) |

The practical effect: while difficulty was lowest, the same amount of computing power earned block rewards much faster than it does now. Miners who were running in the first days therefore hold a larger share of the coins issued so far than miners who join later, and that share shrinks as more hash rate joins and more blocks are mined. Every one of those coins was issued as a normal block reward of 50 TCH; none was created in advance or set aside. At height 6,058 (December 13, 2026) the chain had issued 302,900 TCH, about 1% of the 30,000,000 cap, so most of the supply is still to be mined. Anyone can check the difficulty and the miner of every block in the explorer.

## 5 Accounts, transactions and fees

### 5.1 Why accounts

Some proof-of-work chains keep track of money as separate "coins" called unspent outputs. A wallet balance is the sum of the outputs it can spend, and a payment picks some of them, pays the receiver, and usually sends the change back to a new output. That works well, but wallets have to manage lists of outputs and change addresses, and users sometimes see several addresses.

TachyonCoin uses accounts, which work more like a bank balance. Each address has one balance and one counter, the nonce. A payment says "move this amount from this account to that account", and the nonce goes up by one each time, so the same signed payment cannot be used twice and payments from one account stay in order. For normal people this means one address and one balance that is easy to read. For wallets it means no choosing outputs, no change outputs and a simple history of sent and received payments. The trade-off is that payments from the same account must be mined in nonce order.

### 5.2 Accounts, addresses and transactions

A legacy account is identified by a 32-byte Ed25519 public key and holds a TCH balance and a nonce. A legacy TachyonCoin address is the string `tch1`, then the 64 hex characters of the public key, then 8 hex characters that are the first four bytes of the double SHA-256 of the key: 76 characters in total. A new default account is an ML-DSA-44 vault whose address starts with `tchq1` (77 characters). (Test networks use the prefixes `ttch1` / `ttchq1` and `rtch1` / `rtchq1`, and different magic bytes and ports, so addresses cannot be confused across networks.)

A transfer names a sender, a receiver, an amount, a fee and a nonce. A legacy Ed25519 sender signs the hash of the canonical encoding (format tag `TACH.tx.v2`). An ML-DSA-44 sender signs `TACH.tx.v3`. The nonce must equal the sender's current account nonce (a node will queue up to 32 ahead), which prevents replay and orders a sender's payments. Transactions declare the accounts they touch; the executor runs transactions with disjoint accounts in parallel "waves" and conflicting ones in later waves, and the result is identical to running them one after another.

The minimum fee is 4 base units (0.00000004 TCH). It comes from the node's fee schedule (1 base unit of execution fee plus a small amortized share that is dormant on mainnet) and is part of the transaction-validity check. Fees go to the miner of the block that includes the transaction. At this size the fee is a spam deterrent, not an income source, and it can be changed only by a software update that node operators choose to run.

### 5.2.1 Dynamic fee market (Phase 2, from block 14,700)

Phase 2 was merged in pull request #2 (commit `6c6b697`). From block 14,700 the fixed minimum becomes the base of an adaptive floor:

- Block limit. A block may carry at most 1,000,000 weight units and at most 1,048,576 bytes. Weight is the serialized size of the transactions.
- Fee floor. The floor starts at 4 base units. The node looks at the last 8 blocks. If together they were at least 90% full, the floor rises by one eighth (at least 1 base unit). If together they were at most 50% full, the floor falls by one eighth, but never below 4 base units. The floor is capped at 1,000,000 base units (0.01 TCH). Between 50% and 90% it stays where it is.
- Choosing transactions. The miner fills a block by fee per weight unit, while keeping each sender's transactions in nonce order. 100% of fees go to the miner.
- Estimates. The node's `tachyoncoin_estimatefee` call returns the current floor and a recommended fee based on recent fee rates.

The fee is still paid in TCH and still does not create new coins. Issuance is unchanged: the 30,000,000 TCH hard cap stays, and there is no tail emission.

### 5.3 Soft receipts

A soft receipt is a quick sign that a payment has been received by a node and is waiting to be mined. It is meant to make paying feel fast. It is not a confirmation and not finality.

A simple example: a customer buys a coffee and pays 2 TCH from the browser wallet. The wallet signs the payment and sends it to a node, which checks the signature, the balance, the nonce and the fee, and puts it in its pool of waiting transactions (the mempool). Within moments the shop's screen can show that the payment was received and is waiting for a block, so the shop can hand over the coffee for a small purchase the way it would accept a card tap. The payment is only confirmed when a miner puts it in a proof-of-work block, which on average takes one block time, and it gets safer with each block added after that. Until then the payment could still be dropped, or lost if the block that holds it is reorganized away.

Today the node that receives a payment can report it, but because relay with retries is still rolling out and not every node has updated (section 6.3), "seen" can still mostly mean seen by that one node. As relay improves, a payment seen in the mempool can be passed on to other nodes, and the wallet work in progress is meant to show how many peers have seen it and to warn if a conflicting payment that spends the same funds appears. Even then, a soft receipt will remain a good sign, not a guarantee. For larger amounts, wait for confirmations.

## 5.4 Post-quantum vaults (`TACH.tx.v3`, activation height 12,300)

From mainnet block 12,300, TachyonCoin accepts a second signature scheme: NIST FIPS 204 ML-DSA-44, a lattice-based signature designed to resist attacks from quantum computers. These accounts are post-quantum vaults. Classic `tch1` accounts keep using Ed25519 and are unchanged. Newly created wallets now default to these ML-DSA-44 vaults. Holders of `tch1` coins migrate by creating a new wallet and sending the balance to its `tchq1` address. This does not make TachyonCoin fully quantum-proof: coins left on an old `tch1` address whose Ed25519 public key is already known remain exposed to a future quantum attack on that signature scheme until they are moved.

A vault address starts with `tchq1`. The ML-DSA-44 public key is 1,312 bytes, too large to put in an address, so the account id is a 32-byte value derived from that key: `SHA256("TACH.pq.addr.v1" || counter || public key)`, with the counter increased until the result is not a valid Ed25519 curve point. That keeps vault ids separate from ordinary `tch1` public keys, so nobody can spend a vault with an Ed25519 signature. A `tchq1` address is `tchq1`, then the 64 hex characters of the account id, then the same 8-hex-character checksum used by `tch1`. Transactions signed with ML-DSA-44 use the format tag `TACH.tx.v3` and carry the 1,312-byte public key and the 2,420-byte signature. The node checks that the public key hashes to the sender's account id.

Before block 12,300, consensus rejects post-quantum transactions and payments to or from `tchq1` accounts, including a miner payout to a `tchq1` address. From block 12,300 they are valid. The node reports this in `tachyoncoin_getChainHead` as `pq_activation_height` and `pq_active`. ML-DSA-44 protects the signature itself; it does not change proof of work, the supply cap, or the fact that the software has not had an independent security review.

## 5.5 Native covenants and spending rules (`TACH.tx.v4`, activation height 12,300)

From mainnet block 12,300, a new transaction format, `TACH.tx.v4`, adds built-in spending rules enforced by the node. There is no general-purpose program code in these rules. Each rule is a fixed operation checked by consensus. Both `tch1` (Ed25519) and `tchq1` (ML-DSA-44) accounts can sign `TACH.tx.v4` transactions. Before block 12,300, nodes reject `TACH.tx.v4` in the mempool and in blocks. `tachyoncoin_getChainHead` reports `defi_activation_height` and `defi_active`.

Each covenant gets a deterministic id `tchv1` followed by 40 hex characters, taken from the first 20 bytes of `SHA256("TACH.vault.v1" || creation transaction hash)`. Coins locked in a covenant leave the owner's spendable balance and stay locked until the covenant's own rules release them. Covenant state is part of the chain state and is rebuilt by replaying blocks, including after a restart or a reorganization.

- Dead-man's switch / inheritance vault. The owner locks TCH and names a beneficiary and an inactivity window of at least 1 block. The owner can ping the vault (optionally adding TCH) or withdraw from it; either action resets the timer to the current block height. If the owner does nothing for the inactivity window, the beneficiary can claim the remaining vault balance. A claim before the window has passed is rejected. Withdrawing the whole balance closes the vault.
- Time-locked clawback security vault. The owner locks TCH and names a recovery address and a delay of at least 1 block. To withdraw, the owner starts a withdrawal to a destination; it can be finalized by anyone only after the delay has passed. Before or after that, the recovery address can cancel any pending withdrawal and sweep the whole vault balance to the recovery address immediately. This is meant for a case where the owner's key is stolen: the recovery key can pull the funds back during the delay.
- Native M-of-N multisig. A vault is created with a threshold M and between 1 and 10 distinct signers, and M must be between 1 and N. Signers may be `tch1` or `tchq1` accounts, mixed in one vault. Anyone can deposit more TCH. A signer proposes a payment to a recipient, which counts as that signer's approval. Other signers approve the proposal by its id. When the number of distinct approvals reaches M, the payment executes. A signer cannot approve the same proposal twice, and an account that is not a signer cannot propose or approve. Proposal ids increase inside the vault, so an approval refers to one proposal.
- Native HTLC (hash time-locked contract). The sender locks TCH for a recipient, with a 32-byte SHA-256 hashlock and a timelock height that must be later than the block that creates it. The recipient claims by revealing a preimage whose SHA-256 equals the hashlock. The sender can refund the locked TCH once the block height reaches the timelock. This supports atomic swaps between parties who agree on the same hashlock.

These covenants are consensus rules in the node. They are not a promise that funds are safe from every mistake: a lost owner key, a wrong beneficiary, or a wrong recovery address is still the user's responsibility, and the network is early and small.

## 5.6 Native tokens (`tcht1`) and the built-in constant-product DEX (`tchp1`)

The same `TACH.tx.v4` upgrade, from block 12,300, lets anyone create a native token on TachyonCoin and trade it against TCH in a built-in pool. Token balances are held by the same `tch1` and `tchq1` accounts.

### Native tokens

- Create.`token_create` sets a name (1 to 32 printable ASCII characters), a symbol (1 to 12 characters, uppercase letters and digits), decimals (0 to 8), an initial supply, a maximum supply (at least the initial supply, and greater than zero), and whether the token is mintable. Creating a token burns 10 TCH from the creator, in addition to the normal transaction fee. The burned TCH is removed from the creator's balance and is not paid to anyone, so it reduces the amount of TCH that can still be spent. It does not create new TCH and does not raise the 30,000,000 cap. The node reports the burned total as `burned` in `tachyoncoin_getsupply`.
- Contract address. The token's immutable on-chain address, its CA, is `tcht1` followed by 40 hex characters: the first 20 bytes of `SHA256("TACH.token.v1" || creation transaction hash)`. The initial supply is credited to the creator.
- Transfer, mint and burn. A holder can transfer a token to any `tch1` or `tchq1` account. If the token is mintable, only its creator can mint, and only while the total supply stays at or below the maximum supply. A non-mintable token cannot be minted. Any holder can burn their own tokens, which lowers that token's total supply.

A token is only a ledger entry with a name and a supply chosen by its creator. The chain does not judge whether a token is useful, and a name or symbol is not unique: two tokens can share a symbol, so the `tcht1` CA is the identifier to check.

### Built-in constant-product DEX

Each token can have one canonical pool against TCH. The pool id is `tchp1` followed by 40 hex characters, the first 20 bytes of `SHA256("TACH.pool.v1" || token CA)`. The pool uses the constant-product rule x × y = k.

- Create a pool. The creator deposits TCH and the token, both greater than zero. The pool mints `floor(sqrt(tch_amount × token_amount))` liquidity shares, keeps 1,000 of them locked, and credits the rest to the creator. The initial liquidity must be above that 1,000-share minimum.
- Add liquidity. A provider deposits TCH and tokens. The shares minted are the smaller of the two proportional amounts, and the deposits actually taken are rounded up so existing providers are not diluted. A `min_lp_shares` limit rejects the transaction if fewer shares would be minted.
- Remove liquidity. Burning liquidity shares returns a proportional share of the TCH reserve and the token reserve, subject to `min_tch_out` and `min_token_out`.
- Swap. An exact-input swap, either TCH to token or token to TCH, charges a 0.30% fee that stays in the pool for liquidity providers. With input reserve R<sub>in</sub> and output reserve R<sub>out</sub>, the output is `floor((amount_in × 997 × R_out) / (R_in × 1000 + amount_in × 997))`. The output must be at least `min_amount_out` and must be less than the output reserve. The arithmetic uses 128-bit integers so intermediate products do not overflow 64-bit amounts.

Pool prices move with trades. Slippage limits protect a trader only as far as the limits they set. Nothing here is a price promise.

## 5.7 Native zk-STARK verifier and rollups (`TACH.tx.v5`, activation height 14,700)

Phase 3 was merged in pull request #3 (commit `6fcc836`) and has been active since block 14,700. It adds a zk-STARK verifier directly to the node's consensus code. A STARK is a proof that a computation was carried out correctly; the verifier checks the proof without redoing the computation, and the proof reveals nothing beyond its public inputs. The design uses hashes only, with no trusted setup.

- Field. Arithmetic is over the Goldilocks field, the prime p = 2<sup>64</sup> − 2<sup>32</sup> + 1.
- Commitments. Prover data is committed with Merkle trees hashed with SHA-256.
- Challenges. The verifier's random challenges are derived from the proof itself with the Fiat-Shamir transform, which makes the proof non-interactive.
- Checks. The computation is expressed as an AIR (algebraic intermediate representation). The verifier uses DEEP queries and FRI with 32 queries to check that the committed trace satisfies the constraints.
- Zero knowledge. The traces are masked so that the proof does not reveal the witness.
- Security level. With 32 queries, the query soundness is about 96 bits at the blowup factor of 8 used for rollup proofs, and about 128 bits at the blowup factor of 16 used for shielded spends. SHA-256 commitments give 128-bit collision resistance. Proofs are limited to 768 KiB and STARK transaction data to 800 KiB.

Rollups and the shielded pool use the transaction format `TACH.tx.v5`. Rollup operations are:

- `rollup_register` registers a rollup instance, identified by a `tchr1` id, with its verifying information.
- `rollup_deposit` moves TCH from an account into a rollup's escrow on the base chain.
- `rollup_batch` posts a new rollup state together with a STARK proof that the batch is valid. The node accepts the new state only if the proof verifies.
- `rollup_withdraw` pays TCH out of a rollup's escrow to an account, again only with a valid STARK proof.

A rollup runs its own transactions off the base chain and posts proofs of the result. This is new code and has not been independently reviewed. The proof system checks the statements encoded by the built-in AIR circuits; it does not by itself make a rollup's own rules correct.

## 5.8 Optional shielded pool (activation height 14,700)

Phase 3 also adds an optional shielded pool. Using it is a choice: ordinary `tch1` and `tchq1` payments work as before.

- `shield` moves TCH from an account into the pool and adds a commitment to the pool's commitment tree.
- `shielded_transfer` spends notes inside the pool and creates new commitments, with a STARK proof that the spend is valid and that amounts balance.
- `unshield` moves TCH out of the pool to an account.

Commitments are stored in a Merkle tree of depth 16, whose nodes are hashed with the Rescue hash over the Goldilocks field, so the tree holds up to 65,536 commitments. Each spent note reveals a nullifier, and the node keeps a persistent set of used nullifiers so the same note cannot be spent twice. The chain still tracks how much TCH is held in the pool's escrow, so the pool cannot pay out more than was put in. Shielded spends use the larger blowup factor of 16.

Limits to keep in mind: privacy depends on how many other people use the pool, and amounts entering and leaving the pool are visible. The shielded pool is new, unaudited code.

## 6 Network

### 6.1 Peer-to-peer protocol

Nodes talk over TCP port 9733 using framed messages: 4 magic bytes (`54 43 48 4d`, "TCHM" on mainnet), a 12-byte command, a 4-byte length, a 4-byte checksum (first four bytes of double SHA-256 of the payload) and the payload, capped at 2,000,000 bytes. A node announces its height and genesis hash in `version`; peers with a different genesis hash are dropped. Blocks move with `getblocks` / `inv` / `getdata` / `block`, and peer addresses with `getaddr` / `addr`. Connections are short-lived: nodes redial their configured peers about every ten seconds, and each new connection begins with a request for the blocks the other side has beyond the requester's recent history. In our two-node tests, a block mined on one node reached the other within about half a minute.

Protocol versions. Version 1 is the original protocol. Version 2 adds `hello2` (a node nonce and listening port) and `txinv` / `gettx` announcements. Version 3, added in Phase 1 (pull request #5, commit `56c64a1`), is a relay change only; consensus never depends on it.

P2P v3. Version 3 keeps persistent sessions open instead of reconnecting for every exchange, checks that peers are alive with `ping` / `pong`, and keeps sets of already-seen transactions and blocks so the same item is not requested or forwarded again and again. It adds compact blocks, which relay a block as short transaction ids instead of full transactions:

- A node sends a new block as `cmpctblock`: the block header and coinbase, plus a 6-byte short id for each other transaction. The short id is computed with SipHash-2-4 under a key shared per block, so it is small but hard to confuse on purpose.
- The receiver matches short ids against transactions it already has in its mempool. For any it is missing, it asks with `getblocktxn`, and the sender replies with those full transactions in `blocktxn`.
- If the rebuilt block does not match, the node falls back to fetching the full block.

Compact blocks save bandwidth because most transactions are usually already in the receiver's mempool. This matters more with one-second blocks. Version 3 also announces BlockDAG tips. It is backward compatible: older nodes ignore commands they do not know, so a v3 node talks to a v1 or v2 node using only the messages that peer understands.

P2P v4 encrypted sessions. Version 4 is also a relay change. After the usual `version` message, two nodes that both offer encryption run a hybrid handshake: X25519 and ML-KEM-768 (FIPS 203). The two shared secrets are combined with HKDF-SHA256 over a hash of the handshake transcript, including the `version` bytes each side sent. Later messages use ChaCha20-Poly1305, with a separate key and counter for each direction. The ML-KEM-768 implementation is the PQClean portable C code, vendored in the repository; the node does not implement the lattice arithmetic itself.

The genesis hash remains the last 32 bytes of `version`, so a node that has not updated still accepts the advertisement and the session stays in the older plaintext framing. The default setting is `p2p_encryption = prefer`. `require` refuses a peer that will not encrypt. `off` disables encryption. During rollout, seeds can run `prefer` first so old and new nodes keep exchanging blocks.

Each node has an Ed25519 identity key that signs its v4 `version` offer. Operators can pin a seed's identity. The node reports a session id so two operators can compare it out of band. This protects recorded traffic from a later decryptor, and it detects tampering with encrypted frames. It does not, by itself, stop an active man-in-the-middle between two peers that have not pinned each other, and it does not stop Sybil or eclipse attacks. A `prefer` node that is shown a rewritten older `version` will still fall back to plaintext, which is what keeps the mixed network connected.

### 6.2 Other ports

- 9732: the node's JSON-RPC. It listens on `127.0.0.1` only and includes administrative calls. It must never be exposed.
- 9734: the wallet gateway, a small separate service that forwards a short list of read calls (chain head, account, transaction, fee schedule, supply, status) plus submission of already-signed transactions, adds a history index, rate-limits clients and caps request size. It refuses everything else and never holds keys.
- 8080: the local miner screen, bound to `127.0.0.1`.
- 3333: the Stratum port of the zero-sync mining pool on the IONOS server (`67.217.243.187:3333`). Pool miners connect here; it is not a node P2P port.

### 6.3 Current state of the network

Be clear about what exists today. Mainnet has been launched by contributors from ordinary computers. Two public seed peers on an IONOS server, `67.217.243.187:9733` and `67.217.243.187:9743`, are listed in the mining package, so a new node finds the existing chain and syncs it. Two further limits applied to the first version: transaction relay between nodes was not reliable (the older code passes a transaction only to peers connected at that moment, and there is no rebroadcast, so a payment can sit in the pool of the node it was sent to and be mined only if that node mines), and reorganization handling, although hardened with atomic switching and a depth limit, did not return transactions from an abandoned branch to the pool. Relay with retries, peer discovery, and reorganization handling that returns and rebroadcasts those transactions are now built and rolling out in node updates. Not every node has updated yet, so these limits still apply wherever older nodes are involved, and both public seed peers still run on the same IONOS server. These are the first items on the roadmap. As of December 20, 2026, the core upgrades described in this version are active on mainnet: Phases 2 to 4 activated at block 14,700, and the mining package on this site is built from source commit `f8b2e51`, which includes them. Wallets reach the network through a gateway run by contributors, which means that gateway is currently a single point of availability.

## 7 Wallet

The TachyonCoin Wallet is a self-custodial web app (an installable PWA) at tachyoncoin-wallet.vercel.app. Keys are generated inside the browser; they are never uploaded. Existing browser wallets created before the ML-DSA-44 default still use a 24-word recovery phrase for the 32-byte Ed25519 secret. New command-line, miner, and miner-screen wallets default to ML-DSA-44 and store a 32-byte seed in the key file. The public browser wallet remains a separate application; until that application is updated, a holder can still create a `tch1` wallet there and later move funds to a `tchq1` address. The secret is stored on the device encrypted with a key derived from the user's PIN or password (scrypt, then AES-256-GCM; older wallets made with a PIN used PBKDF2-SHA256 and are upgraded to a strong password). Transactions are built and signed on the device; only signed bytes go to the gateway. The wallet shows balances in TCH, transaction history with confirmation counts, a Receive screen with the user's address and QR code, and a Send flow with a confirmation step. Sends accept both `tch1` and `tchq1` addresses. An account login (email or Google) identifies the person to the app but does not protect or recover the wallet: only the 24 words can restore it.

2-of-3 recovery shares. The wallet can split the 24-word recovery phrase into three checksummed shares with Shamir's Secret Sharing over GF(256), computed entirely in the browser. Any 2 of the 3 shares restore the wallet (and its post-quantum vault); any single share reveals nothing. The shares can be downloaded or printed as a recovery and inheritance kit, and the restore screen accepts either the 24 words or 2-of-3 shares. The split and the recombination never leave the device.

The address on the Receive screen is also the address to give a mining program as the place to send the block subsidy.

The repository also includes a command-line wallet, `tachyoncoin-wallet`. With the Phase 3 code it gains two commands. `tachyoncoin-wallet stark-prove` creates a sample STARK proof (a Fibonacci trace) and prints it as hex. `tachyoncoin-wallet stark-verify --proof HEX`, or `--proof-file FILE`, checks a proof and prints `ok` or the reason it failed. These commands are for testing and inspecting the proof system; they are not a shielded-payment interface. The browser wallet does not yet offer rollup or shielded-pool actions.

## 8 Security and known limitations

Honest list, most serious first:

- Small network, small hash rate. Early proof-of-work chains are cheap to out-mine. Anyone with more computing power than all other miners together can rewrite recent blocks. Confirmations are weak evidence until many independent miners exist. Treat early balances accordingly.
- No audit. The code has automated tests, including tests for the four core upgrades, but no independent security review. The RandomX, GHOSTDAG, undo-log and zk-STARK code is new.
- Block timestamps. Before block 6,048, block times were taken from the miner's clock with no rule bounding them, other than the 4× clamp on each retarget. Since block 6,048 (December 13, 2026), the upgrade rules apply median-time and future-time limits and a time-warp limit, which restrict how far timestamps can be moved.
- Mining hardware. Before block 14,700, proof of work was double SHA-256, which specialized hardware computes far faster than CPUs. From block 14,700 it is RandomX, which is designed to run well on general-purpose CPUs and to reduce the advantage of specialized hardware; it does not remove that advantage entirely. RandomX verification uses about 256 MB of memory per node in light mode, and fast mining builds a dataset of about 2 GB.
- The retarget ceiling is set in configuration. The compiled-in proof-of-work limit and the value in the shipped config template differ (`0x1e0ffff0` versus `0x1e00fff0`). Nodes started from the template agree with each other, but a node run with no override would disagree at the first retarget (block 2,016). The contributors must settle on one value, and release it, well before that height.
- Transaction relay with retries and the return of transactions from an abandoned branch are built, but still rolling out; nodes that have not updated keep the older behaviour (section 6.3). Phase 1 adds undo logs so a reorganization rolls back only the blocks involved; if an undo record is missing, the node falls back to rebuilding the selected chain from earlier state, which gets slower as the chain grows.
- Upgrade coordination at block 14,700. Phases 2 to 4 changed consensus rules at block 14,700, which mainnet has passed. A node or miner running software from before the upgrade rejects the new blocks and stops following the chain at that height. The mining package currently offered on this site includes the upgrades (source commit `f8b2e51`); anyone who installed an older package must install the current one.
- BlockDAG considerations. With one-second blocks, miners find blocks in parallel more often. GHOSTDAG keeps well-connected parallel blocks as blue blocks, but a miner whose blocks are often late or poorly connected will see more of them coloured red, and red blocks earn no subsidy. Timestamps on one-second blocks are recorded in milliseconds, and the median-time rules apply to them.
- zk-STARK and shielded-pool considerations. The verifier is new consensus code; a flaw could let an invalid rollup batch or shielded spend be accepted. Privacy in the shielded pool depends on the number of participants, and deposits and withdrawals show amounts. Proof verification costs node time, and proofs can be large (up to 768 KiB).
- Gateway trust. A gateway operator cannot move your funds, but can see which addresses you query, can be offline, and can report wrong data or withhold your transactions. Running your own node removes that trust.
- Wallet code trust. A web wallet runs code served by a website. Compromise of that site or of your device could steal keys. Keep large amounts out of it. Losing the 24 words, or the device without them, loses the funds permanently; sharing them gives the funds away.
- Cryptography. Ed25519, ML-DSA-44, SHA-256 and AES-GCM are standard primitives. ML-DSA-44 is NIST FIPS 204. The composition around them is what is unaudited. Defaulting new wallets to ML-DSA-44 does not retire Ed25519 and does not make every existing address quantum-safe.

## 9 Roadmap

These are intentions, not promises, and the order may change.

| Stage | What | Status |
| --- | --- | --- |
| Launch | Mainnet genesis, node, miner screen, web wallet | Done |
| Whitepaper | This document and the mining package | This release |
| Explorer | A public block and address viewer, live at tachyoncoin-explorer.vercel.app | Live |
| 1. Transaction relay | Reliable relay of transactions between nodes, with retries | Built, rolling out in node updates |
| 2. Seeds and peer discovery | More seed peers and better peer discovery, so new nodes do not depend on one seed node | Peer discovery built, rolling out; one main cloud seed plus a backup today |
| 3. Payment links and QR codes | Payment links and QR codes in the web wallet | In progress |
| 4. Merchant checkout | A simple "Pay with TCH" button and checkout page for merchants | In progress |
| 5. Reorganizations | Better reorganization handling and automatic rebroadcast of transactions | Built, rolling out in node updates |
| 6. Soft receipts | Optional soft-receipt improvements, such as peer counts and conflict warnings, only after the base layer is solid | Planned |
| Later. Faster blocks | Faster confirmation for everyday payments. Implemented as the 1-second GHOSTDAG BlockDAG (Phase 4), active from block 14,700 | Active on mainnet since block 14,700 |
| More miners | CPU-oriented mining through RandomX (Phase 2, from block 14,700); documentation for independent miners | RandomX active on mainnet since block 14,700 |
| Real trades | First real-world transfers and trades between independent participants, once several miners secure the chain | Planned |
| Wrapped TCH on Base | A possible future bridge representation of TCH on the Base network. Not started; it would need a bridge design, an audit and a clear security model, and may never happen. | Possible |

Upgrade status for the rules in sections 5.4 to 5.8, the core upgrades, and later research:

| Stage | What | Status |
| --- | --- | --- |
| Post-quantum vaults | NIST FIPS 204 ML-DSA-44 signatures and `tchq1` addresses (`TACH.tx.v3`) | Active on mainnet since block 12,300 |
| Native covenants | Inheritance vaults, clawback vaults, M-of-N multisig and HTLCs (`TACH.tx.v4`, `tchv1`) | Active on mainnet since block 12,300 |
| Native tokens and DEX | Native tokens with `tcht1` CAs and built-in TCH / token constant-product pools (`tchp1`) | Active on mainnet since block 12,300 |
| Core upgrade, Phase 1 | Undo-log reorganizations (`TACH.undo.v1`) and persistent P2P v3 sessions with compact blocks (pull request #5) | Merged; no consensus change, applies as nodes update |
| Core upgrade, Phase 2 | RandomX v1.2.1 proof of work, 1,000,000 weight-unit block cap and dynamic fee market (pull request #2) | Active on mainnet since block 14,700 |
| Core upgrade, Phase 3 | Native hash-based zk-STARK verifier, rollups (`tchr1`) and the optional shielded pool, `TACH.tx.v5` (pull request #3) | Active on mainnet since block 14,700 |
| Core upgrade, Phase 4 | 1-second GHOSTDAG BlockDAG (`TACH.block.v4`, k = 18) with subsidy scaled by 1/600 for blue blocks (pull request #4) | Active on mainnet since block 14,700 |
| Smart contracts | A sandboxed, deterministic WASM virtual machine is future research. It would need public testnet testing before any mainnet activation height is chosen. It is not in the current consensus rules. | Future research |

## 10 Getting started: mining

Mining TCH takes a computer, a free wallet address and about fifteen minutes the first time.

1. Create a wallet. The miner package and command-line wallet make an ML-DSA-44 wallet whose address starts with `tchq1`. A legacy web-wallet address starts with `tch1` and still receives mining rewards. Write down the recovery material and copy the address from the Receive screen.
2. Download the mining package from the mining page. It contains the node, the miner screen, the mainnet files and a step-by-step guide for Windows (through WSL Ubuntu), macOS and Linux.
3. Run one command with your address; the node builds itself, joins the network and opens a local miner screen at `http://127.0.0.1:8080`. Press START MINING.

Block rewards are paid to the wallet address you supply, not to a key on the mining computer. Read the limitations above first. The package includes the public seed, and it will not start mining on a private chain by accident if the seed list is empty.

Before block 14,700, mining was double SHA-256 on the CPU, a block was targeted every ten minutes across the network, and each block paid 50 TCH. From block 14,700, mining is RandomX on the CPU, the network targets one BlockDAG block per second, and each blue block pays 0.08333333 TCH while red blocks pay no subsidy. Mainnet has passed block 14,700, so a node must run the updated rules to mine and sync. The mining package currently offered on the Mine page is built from source commit `f8b2e51` and includes these upgrades; if you installed an older package, install the current one.

### 10.1 Pool mining and solo mining

There are two ways to mine TCH. Both pay to the miner's own self-custodial address: a post-quantum `tchq1` wallet, or a legacy `tch1` wallet.

- True solo mining. The miner runs a full node, as described above, and mines directly on its own copy of the chain. Solo mining helps decentralize the network, because every solo miner adds an independent node.
- Zero-sync pool mining. Only the pool runs a full node. The miner's computer downloads no chain and runs no local node; it receives RandomX jobs from the pool over the Stratum protocol and returns shares.

Pool RPCs. The node offers two JSON-RPC methods for external miners and pools, both protected by the node's RPC token. `tachyoncoin_getBlockTemplate` returns a candidate block for the current tip, optionally paying a given `miner` address, together with a `template_id`, the proof-of-work preimage, the target and the RandomX key. `tachyoncoin_submitBlock` submits a solved template by `template_id` and `nonce` (or a full `block_hex`); the node checks the proof of work and the block rules, and if the block is valid it adds it to the chain and announces it to peers.

The zero-sync Stratum pool. The pool listens on `67.217.243.187:3333` and is described at tachyon-coin.com/pool. It speaks Stratum (`mining.subscribe`, `mining.authorize`, `mining.notify`). Tachyon Coin hashes a 184-byte (pre-DAG) or 216-byte (BlockDAG) header with a 4-byte little-endian nonce at offset 180, which differs from the header layout that generic RandomX miners such as stock XMRig expect, so pool miners use the standalone `tachyoncoin-pool-miner`, built on Tachyon Coin's native RandomX engine. It runs in `light` mode, or in `fast` mode on machines with enough free memory.

Pool payouts. Rewards are shared by PPLNS (pay per last N shares) over a window of the last 1,000 shares, with a 1% pool fee. Balances are paid out automatically to the miner's `tchq1` or legacy `tch1` address once they reach 1 TCH, after the pool's found block has 6 confirmations. These are pool settings, not consensus rules.

## Appendix A: parameters and where to verify them

| Parameter | Value | Source (in the repository) |
| --- | --- | --- |
| Cap, halving, subsidy, retarget, spacing, header length | 30,000,000 TCH; 300,000; 5,000,000,000 base units; 2,016; 600 s; 184 B | `include/tachyoncoin/types.hpp` |
| Core upgrade activation | block 14,700 for RandomX, the fee market, STARK and the BlockDAG; Phase 1 has no activation height | `kRandomXActivationHeight` (`randomx.hpp`), `kStarkActivationHeight` (`stark.hpp`), `kDagActivationHeight` (`dag.hpp`) |
| RandomX | v1.2.1; key rotation every 2,048 blocks with a 64-block lag; mainnet start bits `0x1f035555`; limit `0x200fffff` | `include/tachyoncoin/randomx.hpp`, `third_party/randomx/VERSION` |
| Block weight and fee floor | 1,000,000 weight units; 1,048,576 bytes; base floor 4 base units; window 8 blocks; raise at 90% full, relax at 50% full; floor cap 1,000,000 base units | `include/tachyoncoin/fees.hpp`, `src/fees.cpp` |
| BlockDAG | GHOSTDAG k = 18; 1 to 10 parents; 1,000 ms target; 144-block LWMA; mergeset limit 512; emission scale 600; blue block 8,333,333 base units in era 0; red block 0 | `include/tachyoncoin/dag.hpp`, `src/dag.cpp` |
| zk-STARK | Goldilocks p = 2<sup>64</sup> − 2<sup>32</sup> + 1; 32 FRI queries; blowup 8 (rollups) and 16 (shielded); shielded tree depth 16; proof limit 768 KiB | `include/tachyoncoin/stark.hpp`, `src/stark.cpp` |
| Undo logs and P2P | `TACH.undo.v1` under key `u:` + block hash; P2P protocol version 4; optional X25519+ML-KEM-768 encryption; 6-byte SipHash-2-4 short ids | `src/undo.cpp`, `src/store.cpp`, `include/tachyoncoin/p2p.hpp`, `src/p2p.cpp`, `src/p2p_crypto.cpp` |
| Mainnet limit bits, magic, ports, prefix, chain id, genesis | `0x1e0ffff0`; TCHM; 9733/9732; `tch1`; `tachyoncoin`; hash above | `include/tachyoncoin/network.hpp`, `src/network.cpp` |
| Header layout, block id, target comparison | Section 3.1 | `src/types.cpp`, `src/pow.cpp` |
| Retarget clamp, work, chain choice | Sections 3.3 and 3.4 | `src/pow.cpp`, `src/node.cpp` |
| Subsidy, scheduled supply | 29,999,999.967 TCH | `src/pow.cpp` (`subsidy_at`, `scheduled_supply`) |
| Minimum fee | 4 base units (reported by the node as `min_fee`); adaptive floor from block 14,700 | `src/node.cpp`, fee schedule |
| Fork 1 activation | block 6,048 | `include/tachyoncoin/types.hpp` |
| Checkpoint | block 5,094 | `src/network.cpp` |
| Post-quantum activation | block 12,300; ML-DSA-44; `tchq1` | `include/tachyoncoin/types.hpp` |
| DeFi activation | block 12,300; `TACH.tx.v4` | `include/tachyoncoin/types.hpp` |
| Token creation burn | 10 TCH, burned | `kTokenCreateBurnBase` |
| DEX fee | 0.30% fee; 1,000 shares locked | `kDexFeeBps`, `kDexMinLiquidity` |
| P2P framing and messages | Section 6.1 | `src/p2p.cpp` |
| Early difficulty and block timing | Section 4.1 | Block headers read from mainnet through the public explorer gateway, December 13, 2026 (height 6,058); `tachyoncoin_getmininginfo`, `tachyoncoin_getsupply` |
| Transaction relay in current code | Sections 6.3 and "Where the network stands today" | `src/p2p.cpp` (session idle timeout, `broadcast_tx`), `src/node.cpp` (`admit`) |
| Gateway methods and limits | Section 6.2 | `ui/gateway.py` |
| Mining package on this site | Source commit `f8b2e51`, which includes the four core upgrades, the RandomX calibration (pull request #7), the seed list (#9) and the stability fixes (#8, #10); its SHA-256 is printed on the Mine page | Mine page; GitHub repository |
| Proof-of-work preimage | 184 bytes before block 14,700; 216 bytes for `TACH.block.v4` (184-byte header + 32-byte DAG parents commitment); 4-byte little-endian `uint32_t` nonce at offset 180 | `src/types.cpp` (`pow_header`, `pow_preimage`, `dag_parents_commitment`) |
| Node slot | 400 ms (`slot_ms = 400`) | `include/tachyoncoin/node.hpp`, `src/node.cpp` |
| Public seed peers | `67.217.243.187:9733` and `67.217.243.187:9743` (IONOS) | Mining package seed list; Mine page |
| Pool-mining RPCs | `tachyoncoin_getBlockTemplate`, `tachyoncoin_submitBlock` (RPC token required) | `src/node.cpp` |
| Stratum pool | `67.217.243.187:3333`; PPLNS over 1,000 shares; 1% fee; minimum payout 1 TCH; 6 confirmations | Pool server configuration; tachyon-coin.com/pool |
| Wallet recovery shares | 2-of-3 Shamir Secret Sharing over GF(256) on the 24-word phrase, in the browser | Browser wallet (tachyoncoin-wallet.vercel.app) |
| Wallet vault and phrase | scrypt + AES-256-GCM (legacy PIN wallets: PBKDF2-SHA256 600,000); 24 words | wallet source (`src/vault.ts`, `src/chain.ts`) |

Not independently verified: the "approx. year" figures (they assume exact ten-minute blocks, or 600 blue blocks per ten minutes after block 14,700) and any real-world hash-rate, block-rate, red-block share or timing, including observed mainnet behaviour after block 14,700, which depend on who is mining. Compiled by Tachyon Coin contributors; corrections are welcome at TachyonCoin@proton.me.