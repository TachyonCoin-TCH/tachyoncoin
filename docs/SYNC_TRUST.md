# Sync trust: checkpoints, local snapshots, and genesis replay

This note records what a Tachyon Coin node trusts and what it verifies on
three recovery paths. It is based on the current code in `src/network.cpp`,
`src/snapshot.cpp`, and `src/node.cpp`. None of these paths is a substitute
for the others.

An external review asked for the three cases to be separated.

## (a) Checkpoint acceptance

Mainnet compiles in the genesis hash and the entries in `kMainnetCheckpoints`, including block 5,094 and later pins listed in `docs/CHECKPOINTS.md`.

`checkpoint_hash(network, height)` returns a hash only for those mainnet
heights. Testnet and regtest have no compiled checkpoints.

When a node accepts a block, including a side-branch block, it compares
the block hash with the checkpoint if one exists for that height. A
mismatch is rejected (`block does not match the checkpoint` or
`side block does not match the checkpoint`). Genesis verification does
the same for height 0.

**Trusted.** The operator trusts the compiled-in hashes as the intended
mainnet blocks at those two heights. Those hashes are part of the node
binary, not data fetched from a peer.

**Verified.** A checkpoint match does not skip the rest of acceptance.
The node still checks the block body and merkle root, parent linkage,
proof of work (for blocks received from the network), timestamps after
fork1, duplicate transactions, execution, the state root, and the
coinbase. A block that matches the checkpoint hash but fails proof of
work or execution is still invalid.

A checkpoint also does not prove that every ancestor was executed by
*this* process if the node later restores from a local snapshot. It only
pins the block id at the checkpointed height.

`min_chain_work` uses the last checkpoint height and the launch
difficulty as a minimum-work floor. That is a sync policy check, not a
replacement for per-block proof of work on network blocks.

## (b) Local snapshot (`TACH.snap.v1`) recovery

On a clean interval (every 1000 blocks) and on shutdown, the node writes
a `TACH.snap.v1` record to its own LevelDB: height, tip hash, state root,
virtual tip, genesis hash, serialized state, DAG tips, and tip states,
followed by a SHA-256 checksum of the body.

On restart, `try_restore_snapshot` loads the newest snapshot that:

- parses as `TACH.snap.v1` with a matching checksum;
- names this node's genesis hash;
- matches a stored selected-chain block at that height, including the
  stored tip hash and state root;
- recomputes `state.root()` and finds the same state root.

If those checks pass, the node installs the snapshot state and indexes
stored blocks. It re-checks transaction merkle roots of stored bodies.
It does **not** re-execute transactions in blocks at or below the
snapshot height. Blocks above the snapshot are executed normally. If
tail replay fails, the node falls back to genesis replay.

**Trusted.** The snapshot is a local artifact written by this node. The
operator trusts:

- the local data directory has not been replaced with a forged snapshot
  plus matching block bodies;
- the checksum, genesis hash, tip hash, and state-root equality checks
  are enough to detect accidental corruption;
- local DB replay may skip re-hashing proof of work for headers this
  node already accepted (`replaying_local`). Linkage, bits, and state
  roots are still checked. Network-delivered blocks always take the
  hash check.

A snapshot is not a proof to a third party. Copying `TACH.snap.v1` from
an untrusted host is not equivalent to verifying the chain.

**Verified.** Checksum, magic, genesis hash, stored tip hash, stored
state root, and recomputed `state.root()`. Tail blocks after the
snapshot height are executed and their state roots are checked. Corrupt
or mismatched snapshots are ignored and the node replays from genesis.

## (c) Full replay from genesis

If no usable snapshot exists, or snapshot tail replay fails, the node
installs genesis and re-applies every stored selected-chain block, then
replays DAG blocks. Each applied block goes through `check_and_apply` or
`accept_dag_block`: body check, linkage, checkpoint comparison, bits,
execution, wave count, and state root.

**Trusted.** As with snapshot recovery, local DB replay skips the
RandomX or SHA-256d hash of headers already stored in this node's
database. The node trusts that those bodies were accepted earlier by
this same data directory. It also trusts the compiled genesis (and
mainnet checkpoints) as the starting point.

**Verified.** Every replayed block is re-executed from the previous
state. Signatures, nonces, STARK proofs, fees, and the resulting state
root are checked again. A stored state root that does not match
execution fails the replay. Missing bodies fail the replay. Genesis
must match the configured or compiled genesis.

This is the strongest of the three local paths: it does not take a
cached post-state as given. It is still not a fresh network sync.
A node that downloads blocks from peers verifies proof of work on those
network blocks even when a later restart would skip re-hashing them
from disk.

## How the three cases differ

| Path | Starting point | Historical execution | Proof of work |
| --- | --- | --- | --- |
| Checkpoint | Compiled hash at height 0 or 5094 | Still required for blocks the node accepts | Required for network blocks |
| Snapshot | Local `TACH.snap.v1` plus stored tip | Skipped at or below the snapshot height; required for the tail | Skipped for local DB replay; required for network blocks |
| Genesis replay | Genesis block | Required for every stored selected-chain block | Skipped for local DB replay; required for network blocks |

Checkpoints pin two block ids. Snapshots speed up restart from local
state. Genesis replay rebuilds state from stored blocks. A cautious
operator who does not trust the data directory should discard snapshots
and, if the stored bodies themselves are in doubt, resync from the
network so proof of work is hashed again.
