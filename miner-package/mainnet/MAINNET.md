# TachyonCoin mainnet parameters

These values are compiled into the node and match `include/tachyoncoin/types.hpp`, `include/tachyoncoin/network.hpp`, and `src/network.cpp`.

| Item | Value |
| --- | --- |
| Chain id | `tachyoncoin` |
| Network name | mainnet |
| Message magic | `54 43 48 4d` (TCHM) |
| P2P port | 9733 |
| RPC port | 9732 (this computer only) |
| New wallet address prefix | `tchq1` (ML-DSA-44) |
| Legacy wallet address prefix | `tch1` (Ed25519; still valid) |
| Proof of work | RandomX after block 14,700 |
| Target spacing | 1 second after the BlockDAG activation |
| Maximum supply | 30,000,000 TCH |

New miner wallets created by `./start-miner.sh` use `tchq1`. Pass a `tchq1` or legacy `tch1` address to mine to a wallet you already have. Both forms are checked for length, hex, checksum, and account type.
