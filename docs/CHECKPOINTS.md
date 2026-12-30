# Shipping mainnet checkpoints

Checkpoints are block hashes compiled into `src/network.cpp`. A node rejects a block at a checkpoint height whose hash does not match. Checkpoints are not a fast-sync snapshot, and they are not consensus by themselves: every other block rule still runs.

## Current pins

Genesis plus the heights listed in `kMainnetCheckpoints`. The hashes added after block 5,094 were read twice from the public gateway `https://rpc.tachyon-coin.com/rpc`, which is the source the public explorer uses.

## Add a checkpoint for a release

1. Pick a height that is buried by well more than 100 blocks.
2. Read the hash from a node you operate:

```bash
python3 scripts/fetch-checkpoint.py --rpc http://127.0.0.1:9732 --height HEIGHT
```

3. Read the same height from a second independent node, or pass `--confirm-rpc`.
4. If the hashes differ, stop. Do not guess.
5. Add `{HEIGHT, "HASH"},` to `kMainnetCheckpoints`, rebuild, and run the tests.
6. Record the height and hash in the release notes.

`scripts/fetch-checkpoint.py` prints a source line. It does not edit the tree.

## What not to do

Do not invent a hash. Do not pin a tip that can still reorg. Do not treat one public gateway as two independent witnesses if both answers come from the same node.
