# TachyonCoin networking (P2P protocol v4)

Relay layer only. Nothing here changes block validity, proof of work, rewards, the fork height
(6048, already active on mainnet), the checkpoint (5094) or difficulty. Old nodes (protocol v1) keep working with new nodes.

## Encrypted sessions (protocol v4)

`p2p_encryption` defaults to `prefer`, so encryption is on whenever the peer supports it. A v4 node signs its encryption offer with a local Ed25519 identity stored in `<datadir>/p2p_identity`. If both peers offer encryption, the TCP dialer sends `ekex1` (X25519 public key and ML-KEM-768 public key) and the listener replies with `ekex2` (X25519 public key and ML-KEM-768 ciphertext). Both sides derive one key for each direction and confirm the transcript with `ekexf`. Later frames are a 4-byte length plus ChaCha20-Poly1305 ciphertext. A length above the cap is rejected before the ciphertext is allocated. Counters never reuse a nonce under the same key; keys ratchet after 2^20 messages or 1 GiB.

A v3 peer sends a 60-byte `version` with the genesis hash last. A v4 `version` inserts the signed offer before that genesis hash, so a v3 node still reads the same tail and the session stays plaintext. `require` refuses that fallback. Optional `p2p_pin` entries (`hex` identity, or `host:port=hex`) reject a seed whose identity does not match.

This hides block and transaction bytes from a passive observer and detects ciphertext tampering. The hybrid X25519+ML-KEM-768 transport does not protect against Sybil, eclipse, or unpinned man-in-the-middle attacks.

## What a node does
- **Transaction relay.** A tx accepted into the mempool (from RPC, the gateway or a peer) is announced
  to every peer. v2 peers get a "txinv" (hashes) and fetch with "gettx"; v1 peers get the raw "tx"
  pushed. Every tx is fully validated (signature, fee, chain id, nonce window) before it is added or
  relayed. Per-peer seen-sets stop loops; per-peer token buckets rate-limit "tx" and "txinv".
- **Retries.** A "gettx" that is not answered in 10 s is retried from another peer that announced the
  same hash. Txs submitted to this node are re-announced with backoff (60 s, doubling to 30 min); relayed
  txs every 10 min (doubling to 1 h), until mined or expired (72 h).
- **Mempool sync on connect.** A new peer gets the whole mempool announced (up to 5000 hashes; v1 peers
  get up to 200 raw txs), so a node that joins late still learns pending payments.
- **Blocks.** New tips are announced at once to peers that are within one getblocks page (64 blocks)
  of our tip. A peer whose advertised height is farther behind is offered the next selected-chain
  hashes instead of the live tip, so IBD is not flooded with unconnectable orphans. v1 peers are
  offered the next 64 blocks after their estimated height. Sync pages through getblocks 64 blocks at
  a time. A hash already requested from one peer is not requested again from another until the
  8 s retry timeout. A one-hash `inv` during paging is treated as a live tip announcement and does
  not stop IBD. `getblocks`/`inv` still advertise selected-chain hashes for IBD. `getdata` serves
  any stored block by hash, including side-DAG parents that are not on the selected chain. Serving
  a block does not raise the peer's estimated height: a download request is not proof the peer
  already has that height. A peer's `getblocks` offset does update that estimate. An accepted
  block also updates that estimate; an orphan or invalid payload does not. Cursor paging
  advances only on the `inv` that answers our own `getblocks`, so catch-up offers cannot skip
  pages. An orphan block is kept in a bounded pool (512 blocks / 64 MiB / 60 s when synced;
  4096 blocks / 128 MiB / 10 min during IBD) and the missing parent hashes are requested with
  `getdata` (depth 96, 1024 in-flight asks, 4096 during IBD). Duplicate copies of an orphan
  already in the pool are ignored. When a parent arrives, waiting orphans are retried. During
  IBD the pool prefers to evict unsolicited entries and keeps orphans whose parents are still
  being fetched, so a DAG batch is not dropped before those parents arrive. Parent fetch uses
  the existing `getdata`/`block` messages, so a patched node can pull missing DAG parents from
  an unpatched peer that already has them. On a synced node a parent that is still missing
  after 24 s is given up: dependent orphans are dropped, the hash is not re-asked for 60 s,
  and the peer is scored.
- **IBD and live tips.** A node is in IBD while a catch-up page is outstanding, or while it is
  behind the median ready-peer height and has recently received a block it requested. While
  catching up, unsolicited blocks more than 96 heights ahead of the local tip are deferred
  until IBD reaches them. Blocks this node asked for are kept even when they arrive out of
  order or ahead of the local tip, because dropping them would stall catch-up. Requested-block
  tracking lasts 10 minutes during IBD so a slow DAG/RandomX page cannot turn a solicited
  parent into an unsolicited orphan. Unresolved parents of catch-up orphans do not add ban
  score. This is receiver-side, so an updated miner can sync from an unpatched seed that still
  gossips live tips. The catch-up flag starts on the first multi-hash `inv` of unknown blocks
  or on the first solicited block while behind peers, and is refreshed when a solicited or
  accepted block arrives. Advertising hashes that never connect does not keep the flag alive,
  and it expires if paging stalls for 120 s.
- **Orphan floods.** Each peer has an orphan token bucket (burst 24, refill 2/s) for unsolicited
  orphan `block` messages. Excess unsolicited orphans are dropped. Blocks this node requested
  with `getdata`, and out-of-order DAG blocks that arrive during honest IBD, do not spend that
  bucket, so interleaved multi-peer IBD and out-of-order page delivery cannot ban an honest
  seed. If requested parents stay unknown at a synced node, the sender gains ban score and is
  banned at 100. A synced node still bans a peer that floods unsolicited unresolvable or
  divergent-fork orphans, and still scores invalid blocks, bad proof of work, mutated bodies,
  bad checksums, and oversized messages.
- **Reorgs.** Txs from disconnected blocks return to the mempool if still valid. A pending tx whose
  nonce was used by a different confirmed tx is dropped and reported as "conflicted". Undo logs make
  the state rollback O(disconnected + reconnected); genesis replay is used only when a pre-upgrade
  block has no stored undo entry. After the tip changes, including after a reorg, pending txs are
  re-checked against the next block's ML-DSA context and STARK public-input version. A tx that fails
  is evicted and the reason is logged.
- **Compact blocks (protocol v3).** New tips are pushed as `cmpctblock` (header, SipHash-2-4 short
  tx ids). The receiver rebuilds the block from its mempool; missing indexes are fetched with
  `getblocktxn` / `blocktxn`. v1/v2 peers still use `inv` / `getdata`. Sessions stay up with ping/pong.
- **Peers.** Seeds come from: the built-in list (mainnet: 67.217.243.187:9733 first, then 67.217.243.187:9743, listed in src/network.cpp), seednode = [...] in the
  config, <datadir>/seeds.txt (one HOST:PORT per line), --seednode HOST:PORT, TACHYON_SEEDS=H:P,H:P, and
  DNS seeds (dnsseed = [...], --dnsseed, TACHYON_DNS_SEEDS; every A record is used).
  TACHYON_NO_DEFAULT_SEEDS=1 or --no-default-seeds skips the built-in list. Nodes exchange addresses
  (getaddr/addr, IPv4 literals only, at most 64 per message, private addresses only between private
  peers) and tell each other their listening port ("hello2"). The address book is saved to
  <datadir>/peers.json. Target 8 outbound peers; seeds retry every 5-60 s, other addresses back off up to
  1 h. A node that dials itself (own public IP in the seed list) notices and stops.
- **Ban score.** Invalid txs (+10), invalid blocks (+10), malformed messages (+20), floods (+5). 100
  points bans the IP for 24 h. Points decay by 1 per minute.

## Adding seeds
Extra seeds only help if they are always-on public nodes with TCP 9733 reachable from the internet.
Add one line per seed to ~/.tachyoncoin/seeds.txt (or SEEDS.txt in the miner package), or add it to
default_seed_nodes() in src/network.cpp for the next release.

## RPC methods (new)
Wallet-facing gateway names (same answers as the node methods below):
- gateway_txStatus  params {"hash": "<64 hex>"} (also accepts "tx", "txid" or "id")  = tachyoncoin_getTxStatus
- gateway_pendingByAddress  params {"address": "tchq1...", "limit": 1-50}  = tachyoncoin_getPendingTransactions
  (merchants: unconfirmed payments to or from an address, each with its soft-receipt state)

Public through the gateway (rate-limited like other reads):

tachyoncoin_getTxStatus  params {"hash": "<64 hex>"}
  -> {"hash", "state": "unknown"|"mempool"|"conflicted"|"confirmed", "peers_seen": int,
      "first_seen": ms-epoch|null, "local": bool, "confirmations": int, "block_height": int|null,
      "block_hash": hex|null, "conflicts_with": [hex], "tip_height": int, "label": str,
      "in_mempool": bool (only when conflicted), "rejected_reason": str (only when known rejected)}

tachyoncoin_getTxStatuses  params {"hashes": [up to 50]}  -> {"statuses": [same as above], "tip_height"}

tachyoncoin_getPendingTransactions  params {"address": "tchq1...", "limit": 1-50}
  -> {"address", "count", "tip_height", "txs": [getTxStatus fields + kind, sender, receiver, amount, fee, nonce]}

tachyoncoin_getMempoolInfo -> {"size", "max_size", "local", "conflict_slots", "expiry_hours"}

tachyoncoin_getNetworkStats  params {"window": 1-144, default 30}
  -> {"height", "tip_hash", "tip_time_ms", "bits" (hex), "difficulty" (relative to the pow limit, 1.0 =
      easiest), "expected_hashes_per_block", "target_spacing_secs", "retarget_interval",
      "next_retarget_height", "window_blocks", "avg_block_time_secs"|null, "est_hashrate_hps"|null,
      "mempool", "peers", "inbound", "outbound"}
  Hashrate = total work of the last window blocks / time between them. It is an estimate.

gateway_getHistory now adds "state": "confirmed" and "confirmations" to each item, and a "pending"
list (getPendingTransactions items) for the address.

Local only (127.0.0.1, lists peer IPs; not in the gateway):
tachyoncoin_getPeerInfo -> {"count", "peers": [{"id", "addr", "inbound", "version", "relay", "ready",
  "listen_port", "ban_score", "connected_ms", "txs_received", "blocks_received"}]}
tachyoncoin_getP2pStats -> persistent peer count, compact blocks sent/received, mempool hits,
  missing-tx recoveries, undo_reorgs_count, fallback_replay_reorgs_count.

tachyoncoin_getNetworkInfo -> {"p2p", "protocol_version", "listen", "inbound", "outbound",
  "known_addresses", "banned", "tx_requests_in_flight", "seeds", "height", "mempool",
  "peer_height" (lower median of ready peers, or null), "syncing"}
bash ui/net-status.sh prints both in plain words.


## Block body check and mutated blocks (Merkle hardening, December 2026)

No consensus change: the fork height (6048), the checkpoint, proof of work and the block and
transaction formats are untouched. Every block that was valid before is still valid, and every
block that was invalid is still invalid.

The problem it closes. A block's hash covers the header, and the header holds the tx root, not the
transactions. So two blocks with different transaction lists can share one hash. The Merkle tree
repeats the last hash of an odd-sized level, so repeating the last transaction(s) of a block
gives the same root (the Bitcoin CVE-2012-2459 shape). A node must therefore never treat "this
hash is bad" as a fact about a block it was only handed a wrong body for.

What changed:
- merkle_root() can also report a mutated flag: two real (not padding) sibling hashes are equal at
  some level. The root it returns is the same as before.
- check_block_body() runs first on every block, before any other check: it computes the tx hashes,
  the mutated flag and the root (the header-bound root from block 6048 on, the plain root before)
  and rejects a mutated or mismatched body. A mutated block can never be valid anyway: the repeated
  transaction fails its nonce.
- Side-branch blocks (parent known, not the tip) used to be stored after only the proof-of-work check.
  A mutated twin could take the hash slot, the real block would then be ignored as "known", and
  the later reorg onto that branch failed. They now pass the body check before they are stored, so
  everything held in memory matches its hash.
- Nothing is remembered about a rejected body. There is no "invalid block" cache, and the real block
  with the same hash is accepted when it arrives from anyone.
- A peer that sends a block whose body does not match its header gets 10 ban points (the same price
  as an invalid block; 100 bans the IP for 24 h, points decay 1 per minute). This is the new
  "BadBody" verdict and is logged as "p2p block: ... mutated merkle tree" or "tx merkle root mismatch".
  Blocks from honest peers never trigger it, and the orphan, clock-skew and deep-reorg cases still cost nothing.

Not affected: a 64-byte transaction cannot be mistaken for an inner node. Transaction hashes start with
"TACH.tx.v2" and cover far more than 64 bytes, inner nodes start with "TACH.merkle.v1", and no transaction
can be 64 bytes long.

Unchanged and deliberately left alone: the signature bytes of a transaction are not part of its hash,
so a block's raw bytes can differ in signature bytes only while the hash stays the same. The block is
still accepted or rejected on what the signature proves, and nothing is cached by hash.
