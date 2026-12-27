TachyonCoin (TCH) mainnet miner package
=======================================

Easiest: paste this one line in your Linux terminal (Ubuntu, WSL Ubuntu or Chromebook Linux):

  curl -fsSL https://tachyon-coin.com/install.sh | bash

Or, from this folder, one command:

  ./start-miner.sh

No web wallet is needed. The first time, ./start-miner.sh makes a wallet on this computer and
mines to it. New wallets are ML-DSA-44; the address starts with tchq1. Legacy tch1 wallets
still work. It prints your address and the key file (~/.tachyoncoin/miner-wallet.json).
BACK UP THAT KEY FILE. If you lose it, you lose the TCH in that wallet.
Later starts reuse the same wallet.

Already have a web wallet? Mine to it instead:  ./start-miner.sh tchq1YOUR_ADDRESS

See your address and key file later:  ./show-wallet.sh
Check height, peers and balance:      ./check-miner.sh
Stop:                                ./stop-miner.sh

The miner screen is at http://127.0.0.1:8080 and shows the balance of the wallet you mine to.
Full instructions: MINING-GUIDE.md

What is here
  start-miner.sh / stop-miner.sh / check-miner.sh / show-wallet.sh   the commands you use
  SEEDS.txt                                        peers to join (one HOST:PORT per line)
  mainnet/                                         mainnet parameters, genesis block, config template (no secrets)
  MINING-GUIDE.md                                  full instructions
  CMakeLists.txt src/ include/ ui/ ...             the TachyonCoin source code

This package contains no keys, no wallet, no accounts and no personal data. Your node creates its own
keys on your computer the first time it runs, in ~/.tachyoncoin. Keys are never uploaded anywhere.

TachyonCoin is experimental and unaudited. No promise of value is made.
