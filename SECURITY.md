# Security Policy

Tachyon Coin (TCH) is an open-source, fair-launch layer-1 blockchain. We welcome
responsible disclosure of security issues from researchers and users.

## Reporting a vulnerability

Please report suspected vulnerabilities privately by email to:

**TachyonCoin@proton.me**

Do not open a public GitHub issue, pull request, or social media post for a
suspected vulnerability, and do not publish details until a fix is available.

Please include, as far as you can:

- the affected component and version or commit
- a description of the issue and its impact
- steps to reproduce, or a minimal proof of concept, against a local regtest or
  test node (never against the public mainnet or other people's nodes)
- any suggested fix

You may encrypt your report if you wish; ask for a public key in a first,
detail-free email.

## Scope

In scope:

- the C++ node (`tachyoncoin-node`), wallet (`tachyoncoin-wallet`) and miner binaries
- the P2P network protocol and block/transaction validation
- RandomX proof of work and GHOSTDAG consensus implementation
- the public RPC gateway (`ui/gateway.py`) and local miner UI (`ui/proxy.py`)
- the Stratum pool server (`pool/tachyon_pool.py`), `libtachyon_pow.so` and
  `tachyoncoin-pool-miner`
- the self-custodial browser wallet (client-side key handling, encrypted vaults,
  recovery phrases)

Out of scope:

- denial of service that requires more resources than a normal peer or client
  would use, and volumetric attacks against public infrastructure
- issues in third-party services, hosting providers, or social media accounts
- reports from automated scanners without a demonstrated impact
- social engineering of maintainers or users

## Supported versions

| Branch | Supported |
| ------ | --------- |
| `main` | Yes       |

Only the latest `main` is supported. Fixes are released there.

## Response expectations

- We aim to acknowledge a report within 3 days.
- We aim to give an initial assessment within 7 days and keep you updated on
  progress.
- Once a fix is released, we are happy to credit reporters who want credit, using
  the name or handle they choose.

## Safe harbor

Good-faith research that respects this policy, avoids privacy violations and
service disruption, and does not access or modify other people's funds or data
will not be pursued by the project. Please test only on systems you own or on a
local regtest network.
