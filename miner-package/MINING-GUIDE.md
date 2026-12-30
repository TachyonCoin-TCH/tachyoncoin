# TachyonCoin (TCH) mining guide: mainnet

This package lets you run a TachyonCoin mainnet node and mine TCH with your computer's CPU. Rewards are paid to a wallet that the miner makes on your own computer, or to a wallet address you already have.

Please read "Before you start" once. TachyonCoin is new, experimental software with no audit. Nothing here is a promise that TCH will be worth anything.

## Before you start

- You need: a computer that can stay on (Windows 10/11, macOS or Linux), about 2 GB of free RAM, 2 GB of disk, and an internet connection.
- You do **not** need to make a wallet first. `./start-miner.sh` makes one on your computer the first time. New miner wallets are ML-DSA-44 post-quantum wallets; the address starts with `tchq1`.
- If you already use the web wallet, you can mine to it instead: `./start-miner.sh tchq1YOUR_ADDRESS`. A legacy `tch1` address still works.
- Existing `tch1` wallets keep working. To move coins off an old Ed25519 address, create a new wallet and send the balance to its `tchq1` address. This does not make every old address quantum-safe: a `tch1` address whose public key is already known remains exposed until the coins are moved.
- **Never share your wallet key file or your 24 words with anyone**, including anyone who says they are from TachyonCoin. Nobody needs them to help you mine.
- The reference miner uses one CPU thread. Mining slows your computer a little. You can stop it at any time.
- **Network status:** mining is open. Your node joins the real chain through the public seeds that are already listed in `SEEDS.txt` in this folder (`67.217.243.187:9733` first, then `67.217.243.187:9743`). Your node also learns other peers from the ones it meets, remembers them in `~/.tachyoncoin/peers.json`, and passes pending payments on to every peer it is connected to. If `SEEDS.txt` ever has no address, the start script refuses to mine, so you do not accidentally build a private chain whose blocks would be thrown away later.

## Easiest way: one line

On Ubuntu, WSL Ubuntu or a Chromebook's Linux terminal, paste this one line and press Enter:

~~~
curl -fsSL https://tachyon-coin.com/install.sh | bash
~~~

It installs what the node needs (it asks for your password if needed), downloads and checks this package, unpacks it to `~/tachyoncoin-miner`, keeps your existing wallet files, moves an old private chain aside as a backup instead of deleting it, builds and starts the miner, and prints your wallet address, the backup reminder, the miner screen link and a peers check. Running it again is safe. The manual steps are below.

## 1. Install what the node needs

### Windows (uses WSL Ubuntu)

1. Open PowerShell as Administrator (right-click Start, "Terminal (Admin)") and run:

~~~
wsl --install -d Ubuntu
~~~

2. Restart when asked. Open **Ubuntu** from the Start menu and choose a username and password (you will not see the password as you type).
3. In the Ubuntu window run these two lines, one at a time (Ubuntu 24.04 or newer is required):

~~~
sudo apt update
sudo apt install -y build-essential cmake python3 python3-cryptography unzip pkg-config libssl-dev libsodium-dev libsecp256k1-dev nlohmann-json3-dev libcurl4-openssl-dev libleveldb-dev libgtest-dev
~~~

4. Windows must not sleep while you mine: Settings, System, Power, set Sleep to Never (plugged in).

### Linux (Ubuntu 24.04 or newer, Debian 13)

Run the same two `apt` lines as above.

### macOS (pool mining)

Pool mining works on Apple Silicon and Intel Macs. From a source checkout:

~~~
bash scripts/install-macos.sh
~~~

That starts zero-sync pool mining to `67.217.243.187:3333`. A new wallet is `tchq1` and is stored in `~/.tachyoncoin`. The full-node miner screen in this package is still aimed at Linux and WSL.

## 2. Get the package and unpack it

Download `tachyoncoin-miner-mainnet.zip` from the Mine page of the TachyonCoin website.

**Windows:** the file is in your Windows Downloads folder. In the Ubuntu window, list your Windows user names, then copy the zip (replace YOURNAME with your Windows user name):

~~~
ls /mnt/c/Users
cp /mnt/c/Users/YOURNAME/Downloads/tachyoncoin-miner-mainnet.zip ~/
~~~

**Linux and macOS:** copy the zip to your home folder.

Then:

~~~
cd ~
unzip tachyoncoin-miner-mainnet.zip
cd tachyoncoin-miner
~~~

## 3. Start mining

~~~
./start-miner.sh
~~~

The first time, it makes a wallet on this computer and prints your `tchq1` address and the key file, `~/.tachyoncoin/miner-wallet.json`. **Back up that key file** to a USB stick or another safe place. If you lose it, you lose the TCH in that wallet. Anyone who gets the file can spend your TCH. Later starts reuse the same wallet. To make a legacy `tch1` wallet on that first start, run `TACHYON_WALLET_TYPE=tch1 ./start-miner.sh`.

Already have a wallet? Mine to its Receive address instead:

~~~
./start-miner.sh tchq1PASTE_YOUR_ADDRESS_HERE
~~~

A legacy `tch1` address still works.

The first start builds the software. That takes about 5 to 15 minutes (use `TACHYON_JOBS=1 ./start-miner.sh` on a computer with little memory). Later starts reuse that build. Loading a long saved chain can take a minute or more: the node opens RPC only after that load finishes, and `./start-miner.sh` waits and prints progress while it does. When it is ready it prints your payout address and "Miner http://127.0.0.1:8080".

Open **http://127.0.0.1:8080** in your browser (on Windows, use your normal Windows browser). Press **START MINING**.

A new node starts from the pinned chain snapshot at block 180,000, downloaded from its peers, and then checks every block after it. To sync from genesis instead, start with `TACHYON_FULL_SYNC=1 ./start-miner.sh`. If the screen says **SYNCING x / y**, your node is still catching up. Mining starts by itself once it has caught up, so blocks are not mined on an old, low-difficulty part of the chain and lost. The found list and the session total count only blocks that are still on the chain; a block that was replaced is shown as **ORPHANED**.

## 4. Check on it

In a second terminal window (on Windows, open another Ubuntu window and `cd ~/tachyoncoin-miner`):

~~~
./check-miner.sh
~~~

It prints your node's height, the current difficulty, its connected peers, and the balance of your payout address as seen by your node, plus where the key file is. To see your address and key file again at any time: `./show-wallet.sh`. You can also look at your balance in the web wallet; it shows what the wallet's own gateway has seen.

## 5. Stop

Press Ctrl+C in the window that is running the miner screen, then:

~~~
./stop-miner.sh
~~~

Run `./start-miner.sh` again any time to resume. Your chain data and node keys live in `~/.tachyoncoin`.

## What is on your computer

- `~/.tachyoncoin/miner-wallet.json`: the wallet the miner made for you. **Your mining rewards are here. Back it up.** It never leaves your computer.
- `~/.tachyoncoin/mainnet-keys`: keys the node needs to run (it makes them the first time). Keep this folder private anyway, and do not upload it anywhere.
- `~/.tachyoncoin/mainnet`: the chain data.
- `~/.tachyoncoin/mainnet.conf`: your node's settings (contains the node keys; private).
- Ports: **9733** (peer-to-peer) is the only port the network uses; your node dials out to the seed, so you normally do not need to open anything on your router. **9732** (node control) and **8080** (miner screen) listen on your own computer only. Never forward 9732.

## What to expect, honestly

- Before block 14,700, a block takes about a million hash attempts at the start difficulty, so a normal CPU finds blocks quickly. Difficulty is adjusted every 2,016 blocks, by at most 4 times each time, toward one block per ten minutes for the whole network. Each of those blocks pays 50 TCH until the first halving.
- Starting at block **14,700**, Tachyon Coin switches to RandomX CPU mining, a dynamic fee market, native zk-STARK proofs and the optional shielded pool, and a 1-second GHOSTDAG BlockDAG. Blue blocks pay **about 0.0833 TCH** (`50 / 600`) each. Six hundred blue blocks in about ten minutes still mint about 50 TCH, which keeps the 30,000,000 TCH hard cap and the 300,000-block halving schedule. Red BlockDAG blocks pay 0. After 14,700, difficulty retargets every block toward a 1-second target.
- Rewards are not guaranteed: if two miners find a block at the same time, only the blocks that stay on the selected chain keep their rewards.
- Transactions are not yet passed between nodes; payments made in the wallet are included only by the node the wallet talks to. Relay between nodes is on the roadmap.
- There is no price, exchange or promise of value for TCH.

## Troubleshooting

- **"No seed peer is listed"**: `SEEDS.txt` has no seed line. Restore the seed line in it (see the copy you downloaded), or check the Mine page for a newer seed. `TACHYON_SOLO=1 ./start-miner.sh` starts a private test chain; its blocks are lost when you join the real network.
- **Build fails with "nlohmann_json" or version errors**: your Linux is too old. Use Ubuntu 24.04 or newer.
- **"Genesis ... not the TachyonCoin mainnet genesis"**: something else is using port 9732. Run `./stop-miner.sh` and try again.
- **Start prints "Still loading the saved chain"**: the node is replaying chain data from disk. Leave it running. The default wait is 10 minutes (`TACHYON_NODE_START_TIMEOUT=600`). Do not start a second copy while the first is still loading.
- **"The node process ... exited while loading"**: the node crashed during startup. Read `~/.tachyoncoin/mainnet-node.log`.
- **Browser cannot open http://127.0.0.1:8080 on Windows**: restart the WSL window (`wsl --shutdown` in PowerShell, then open Ubuntu and start again).
- **Node data from a private test chain**: stop the node and rename `~/.tachyoncoin/mainnet` to start fresh on the real network.

## Files in this package

- `start-miner.sh`, `stop-miner.sh`, `check-miner.sh`, `show-wallet.sh`: the commands you use.
- `SEEDS.txt`: addresses of peers to join (one HOST:PORT per line).
- `mainnet/`: the mainnet parameters (`MAINNET.md`), the genesis block in hex, and the settings template with no secrets.
- Everything else is the TachyonCoin source code (C++ node and wallet tool, Python miner screen). You can read all of it before you run it.
