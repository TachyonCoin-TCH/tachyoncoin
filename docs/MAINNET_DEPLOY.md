# TachyonCoin mainnet

You launch the node yourself. [Launch from your own computer](#launch-from-your-own-computer) is the one-command way. The sections after it describe the same parameters and a hosted server.

## Parameters

| Item | Value |
| --- | --- |
| Network | `mainnet` |
| Chain id | `tachyoncoin` |
| Message magic | `54 43 48 4d` (`TCHM`) |
| P2P port | 9733 |
| RPC port | 9732 |
| Address prefix | `tchq1` for new ML-DSA-44 wallets; legacy Ed25519 wallets keep `tch1` |
| Key version byte | `0x54` |
| Data directory | `~/.tachyoncoin/mainnet` |
| Proof-of-work limit | `0x1e00fff0` (built-in default matches the shipped config) |
| Genesis bits | `0x1e0ffff0` |
| Target spacing | 1 second after block 14,700 |
| Difficulty | 144-block LWMA after block 14,700 |
| Subsidy | 0.08333333 TCH per blue block in era 0 |
| Cap | 30,000,000 TCH |
| Genesis coinbase | zero. There is no premine |
| Checkpoints | genesis, 5,094, and the later pins in `src/network.cpp` |
| Genesis hash | `4ac52e650ea41f2fbaf445d30bb58dfd1bff2a3bdc7938333861f1e442000000` |

A node started without `pow_limit_bits` now uses `0x1e00fff0`, the same ceiling as the shipped mainnet config. Genesis itself still carries bits `0x1e0ffff0`.

Public testnet uses magic `54 43 48 54` (`TCHT`), P2P 19733, RPC 19732, prefixes `ttch1` / `ttchq1`, and `~/.tachyoncoin/testnet`. Regtest uses magic `54 43 48 52` (`TCHR`), P2P 29733, RPC 29732, and prefixes `rtch1` / `rtchq1`. Testnet and regtest genesis blocks are signed by the operator key when that node starts. They are not a shared checkpoint.

## Launch from your own computer

One command runs the real chain from a Windows laptop (through WSL Ubuntu) or any Linux machine, with the miner screen. It does not use a server, and it does not turn on anchoring or the bridge.

**1. Install WSL (Windows, once).** Open PowerShell as Administrator and run `wsl --install -d Ubuntu`. Restart when asked, open "Ubuntu" from the Start menu, and pick a username and password.

**2. Install the packages (Ubuntu window, once).**

```bash
sudo apt update
sudo apt install -y build-essential cmake python3 python3-cryptography unzip pkg-config libssl-dev libsodium-dev libsecp256k1-dev nlohmann-json3-dev libcurl4-openssl-dev libleveldb-dev libgtest-dev
```

**3. Get the code.** Copy the zip from your Windows Downloads folder and unzip it. Replace `YOURNAME` with your Windows user name (`ls /mnt/c/Users` lists them).

```bash
cp /mnt/c/Users/YOURNAME/Downloads/tachyoncoin-source.zip ~/
cd ~ && unzip tachyoncoin-source.zip && cd tachyoncoin
```

**4. Launch.**

```bash
./ui/start-mining.sh mainnet
```

Then open http://127.0.0.1:8080 in your Windows browser. The first run builds with 2 compile jobs (`TACHYON_JOBS=1` is slower and lighter, `TACHYON_JOBS=4` is faster), so it takes several minutes. It then:

- creates your keys on this computer in `~/.tachyoncoin/mainnet-keys` (folder mode 700, outside the repo): sequencer, prover, faucet and federation stay Ed25519; the payout wallet defaults to ML-DSA-44 (`tchq1`);
- writes `~/.tachyoncoin/mainnet.conf` from `config/tachyoncoin.mainnet.conf`, with those addresses and secrets, and `miner_payout` set to the payout key. The miner screen uses that same key as its wallet, so its balance is your mining income;
- starts the leader on the existing mainnet genesis (`4ac52e650ea41f2fbaf445d30bb58dfd1bff2a3bdc7938333861f1e442000000`, zero coinbase, no premine) with P2P on `0.0.0.0:9733`, RPC on `127.0.0.1:9732`, the faucet off, and anchoring and the bridge off. It checks that the running node reports that genesis hash;
- serves the CRT miner on port 8080 with a MAINNET tag. Press START MINING to mine. `TACHYON_NODE_MINE=1 ./ui/start-mining.sh mainnet` makes the node seal blocks on its own instead.

Later runs reuse the same keys and chain. RPC opens only after the node finishes loading that saved chain, so a restart can take longer as the chain grows. `./ui/start-mining.sh` waits (default 600 seconds, `TACHYON_NODE_START_TIMEOUT`) and prints progress while the node is still loading. `./ui/stop-mining.sh` stops the node. Ctrl+C stops only the screen; the node keeps running until you stop it.

**Back up `~/.tachyoncoin` and never share it.** It holds the secret keys. Copy it while the node is stopped, onto a USB stick or another computer. If you lose it, the TCH you mined and the leader's keys are gone. Never put it in git, a chat or an email.

### Let other people join

The node prints `HOST:9733`. Inside your home network HOST is the laptop's LAN address. For people on the internet it is your public IP address (or a dynamic-DNS name):

1. Forward TCP **9733** on your router to the laptop. Keep RPC **9732** private. Never forward it.
2. WSL 2 sits behind its own network. Either turn on mirrored networking (Windows 11 22H2 or newer): put `[wsl2]` and `networkingMode=mirrored` in `C:\Users\YOURNAME\.wslconfig`, run `wsl --shutdown`, and allow the port in PowerShell (Administrator) with `New-NetFirewallRule -DisplayName "TachyonCoin P2P" -Direction Inbound -Protocol TCP -LocalPort 9733 -Action Allow` and `Set-NetFirewallHyperVVMSetting -Name '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}' -DefaultInboundAction Allow`; or forward from Windows into WSL with `netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=9733 connectaddress=WSL_IP connectport=9733` (WSL_IP is the first address of `wsl hostname -I`, and it can change after a restart).
3. Send a friend the file `~/.tachyoncoin/mainnet-join.conf`. It has no secrets: it holds public addresses and sets `mode = "follower"`. They build the code the same way, then run:

```bash
./build/tachyoncoin-node --config mainnet-join.conf --addnode HOST:9733
```

`--addnode` keeps retrying. Their node downloads and verifies the chain from yours. The node mines only on the leader, so the leader's laptop has to stay on and awake (Windows: set Sleep to Never) for the chain to keep growing. Some home internet plans block incoming connections, in which case outside peers cannot reach you.

## Server

- 2 CPUs, 2 GB RAM, and 20 GB of disk to begin.
- Open TCP 9733 only to peers you want. Keep RPC 9732 on localhost.
- Clock close to UTC.

## Keys

`./ui/start-mining.sh mainnet` runs `scripts/gen-mainnet-keys.sh` for you on the first start and keeps the files in `~/.tachyoncoin/mainnet-keys`. You can also run the script yourself after building `tachyoncoin-wallet`. The JSON files contain secrets. Do not commit that directory.

Copy the sequencer, prover, faucet, and federation `tch1` addresses into `config/tachyoncoin.mainnet.conf`. Put `keys.sequencer_secret` and `keys.prover_secret` only on the leader, from those offline files. Set `miner_payout` to the wallet that should receive the subsidy. That payout address may be a post-quantum `tchq1` wallet or a legacy `tch1` wallet. The faucet stays off and does not mint.

## Seeds

`dnsseed`, `seednode`, `addnode`, and `connect` are empty in the sample config. The node binary dials the built-in mainnet seeds `67.217.243.187:9733` first and `67.217.243.187:9743` second. Both of those ports are on one server. Add seeds at independent hosting providers with `dnsseed`, `seednode`, `<datadir>/seeds.txt`, or `default_seed_nodes()`. Pin identities with `p2p_pin = "host:port=hex"`. `--addnode HOST:PORT` keeps retrying. `--connect HOST:PORT` dials once. Run a backup wallet gateway on a different provider from the public gateway.

## Start by hand

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j2 --target tachyoncoin-node tachyon-miner tachyoncoin-wallet
./build/tachyoncoin-node --config config/tachyoncoin.mainnet.conf --mine
./build/tachyon-miner --rpc http://127.0.0.1:9732 --blocks 1
```

`--mine` produces a coinbase block when the mempool is quiet. The coinbase pays `miner_payout`, or the sequencer address if that field is empty.

Files you can use when you choose to package a host:

- `deploy/Dockerfile`
- `deploy/docker-compose.yml`
- `deploy/tachyoncoin-node.service`

## Anchoring and the bridge

Both are off: `[bitcoin] enable = false` and `[bridge] enable = false`. Enabling anchoring spends real settlement-chain coins on fees. A settlement `network = "mainnet"` value also needs `bitcoin.allow_mainnet = true`. The bridge needs federation keys you create offline. None of those keys are in this repository.

## Backups

Stop the node (`./ui/stop-mining.sh`), then copy all of `~/.tachyoncoin`: the chain in `mainnet`, the keys in `mainnet-keys`, and `mainnet.conf`. Keep a second copy offline.

## Upgrade before block 160000

From block 160000, ML-DSA-44 transactions must be signed with context `TachyonCoin/tx/v6`, and STARK public inputs use version 2. A transaction signed with the old empty context and still pending at block 160000 is rejected and must be signed again. Update wallets and nodes before block 160000. Details are in [MLDSA_SIGNING.md](MLDSA_SIGNING.md).

## Before you launch

- [ ] Legal review for issuing and operating the network
- [ ] Node and wallet updated before block 160000
- [ ] An independent security audit of this code and of the host
- [ ] Genesis hash recorded in `src/network.cpp` matches the block you expect
- [ ] Keys generated offline and not committed
- [ ] `miner_payout` is a wallet you control
- [ ] Seed lists contain only hosts you run, or stay empty
- [ ] RPC is not open to the internet
- [ ] Anchoring and the bridge still off, unless you have funded them on purpose
- [ ] Backup of the data directory and of the keys


### Wallet apps (phone and desktop)

`./ui/start-mining.sh` (every mode) also starts the wallet gateway, `ui/gateway.py`, on port **9734** and prints its URLs. The TachyonCoin Wallet app talks only to it:

- It forwards the read methods (`getChainHead`, `getAccount`, `getTransaction`, `getFeeSchedule`, `getsupply`, `status`) and `sendTransaction` with already-signed `TACH.tx.v2` bytes.
- It adds `gateway_getHistory`, built from its own index of the chain.
- It refuses everything else, including `generate` and `faucet`.
- It sends CORS headers, rate-limits each IP and caps request size. It never holds keys.
- `TACHYON_GATEWAY=0` turns it off. `TACHYON_GATEWAY_PORT` changes the port.

For phones on your Wi-Fi, enter `http://LAPTOP-LAN-IP:9734` in the app under Settings > Node, and let TCP 9734 through WSL and Windows the same way as 9733 above. For phones anywhere, forward TCP **9734** on the router. Keep 9732 private.

**HTTPS for the web wallet, with no port forwarding.** The phone wallet is an HTTPS web app, and browsers block calls from it to an `http://` node. Install `cloudflared` once, then start with `TACHYON_TUNNEL=1 ./ui/start-mining.sh mainnet`. It opens a Cloudflare quick tunnel to the gateway port **only** and prints `WALLET HTTPS URL https://….trycloudflare.com`; put that URL in the app. The quick-tunnel URL changes on every restart. `./ui/stop-mining.sh` stops the tunnel too.
