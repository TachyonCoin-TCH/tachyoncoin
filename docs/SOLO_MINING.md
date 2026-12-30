# Solo mining with a full node

Pool mining does not add a full node. Solo mining does.

## Start

1. Build the node and create mainnet keys with `./ui/start-mining.sh mainnet` once, then stop that process if you do not want the miner screen.
2. Run `./scripts/solo-mine.sh`. It starts `tachyoncoin-node --config ~/.tachyoncoin/mainnet.conf --mine --snapshot-sync`.
   A new node (empty data folder) downloads the pinned snapshot at block 180,000 from its peers,
   checks its SHA-256 against the hash built into the release, and then validates every block after it.
   If no peer serves that snapshot, the node syncs from genesis instead. To sync from genesis on purpose,
   run `./scripts/solo-mine.sh --full-sync` (or set `TACHYON_FULL_SYNC=1`). `./ui/start-mining.sh mainnet`
   and `./start-miner.sh` in the miner package use the same default; `TACHYON_FULL_SYNC=1` turns it off there too.
   Nodes that already have a chain are not affected.
3. Keep TCP 9733 reachable if you want inbound peers. Keep RPC 9732 on loopback.

The node mines only while it has ready peers, unless `allow_isolated_mining = true`. An isolated mainnet node that keeps mining can build a private branch.

## Pool failover

`tachyoncoin-pool-miner` still accepts a single `--pool HOST:PORT`. Add more pools with another `--pool` or with `--backup-pool`:

```bash
./build/tachyoncoin-pool-miner --pool 67.217.243.187:3333 --backup-pool BACKUP_HOST:3333 --address tchq1...
```

A second pool has to be operated separately. This repository does not add a second public pool address.

## Seeds

Both built-in seeds are still on one server. Add seeds at independent hosting providers in `default_seed_nodes()`, `miner-package/SEEDS.txt`, `dnsseed`, `seednode`, or `<datadir>/seeds.txt`. Pin a seed identity with `p2p_pin = "host:port=hex"`. Run a backup wallet gateway on a different provider from the public gateway.
