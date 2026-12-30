# Detecting and recovering from a deep split

This note is node-local operating guidance. It does not change consensus.

## What a node already refuses

A node refuses a selected-chain reorganization deeper than 100 blocks (`kMaxReorgDepth`). At about 3 seconds per block that is roughly 5 minutes. At the 1-second target it is about 100 seconds. The limit is not scaled in this release. Raising it on only some nodes would let those nodes accept a branch that older nodes still refuse, which splits the network. Leave the compiled limit at 100 unless every live node is upgraded together.

GHOSTDAG can still merge short parallel branches. A split longer than 100 selected blocks does not heal by itself.

## How to notice a split

Compare several independent views, not one gateway:

1. `tachyoncoin_getChainHead` height and `block_hash` on your node.
2. The same call on a second node you run, or on the public gateway.
3. `tachyoncoin_getNetworkInfo`: peer count, `peer_height`, and `syncing`.
4. `tachyoncoin_getPeerInfo`: whether peers are ready and what height they advertise.

Signs of a deep split:

- Your node has 0 ready peers, or every ready peer is on one host.
- Peer heights and hashes disagree with your tip by more than a few blocks for several minutes.
- Two honest nodes you control report different hashes at the same height, and the gap is more than 100 blocks.

On mainnet, a node with peer-to-peer enabled and `allow_isolated_mining = false` stops mining and stops serving block templates while it has zero ready peers, and while it stays behind the peer median. That keeps an isolated miner from extending a private branch. Regtest and testnet still allow isolated mining. A private lab can set `allow_isolated_mining = true`.

## Recovery

1. Stop mining on the isolated node. Do not submit its blocks to a pool or explorer.
2. Confirm the majority hash at a buried height from at least two independent nodes. A checkpoint in the binary is one such pin, not a substitute for checking the live tip.
3. If your tip is on the minority branch, stop the node, move the data directory aside, and resync from peers that match the majority hash. Do not copy a minority data directory onto a majority node.
4. If your node is on the majority branch and an isolated miner later reconnects, the isolated branch is ignored once it is more than 100 blocks behind. Transactions that exist only on the abandoned branch must be sent again.
5. After sync, check `getChainHead` against the independent nodes before turning mining back on.

## What this does not do

The 100-block refusal is local policy. It is not finality. A well-funded miner can still rewrite a short recent history. Wait for the confirmation counts in [CONFIRMATIONS.md](CONFIRMATIONS.md) before treating a large payment as settled.
