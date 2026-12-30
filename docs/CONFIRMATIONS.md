# Confirmations for payments, exchanges, and pool payouts

These are operating rules, not consensus rules. A confirmation count is not finality. The network hash rate is still small, so a short count is weak evidence.

## Defaults

| Use | Default | Config |
| --- | --- | --- |
| Ordinary payment | 6 confirmations | `payment_confirmations` |
| Payment of 10,000 TCH or more | 16 confirmations | `large_payment_confirmations`, `large_payment_threshold` |
| Pool payout maturity | 600 confirmations and 1,800 seconds | pool `--confirmations`, `--min-confirm-age` |

`tachyoncoin_getChainHead` reports the payment thresholds. `tachyoncoin_getTxStatus` reports `required_confirmations` for a confirmed transfer. The command-line wallet prints the wait after a send. The wallet gateway adds `required_confirmations` to history.

Pool payout maturity is separate. The pool waits for its own found blocks to mature before it credits miners. Changing payment guidance does not change pool payouts, and changing pool flags does not change merchant guidance.

## Merchants and exchanges

- Credit an ordinary deposit only after the ordinary confirmation count, and only if the transaction is on the chain your own node follows.
- Credit 10,000 TCH or more only after 16 confirmations, unless you set a stricter local policy.
- For exchange listings, custody, or any balance you cannot reverse, wait longer than 16 confirmations and compare the block hash with a second node. Sixteen confirmations is about one minute at the current block rate, which is still short for a large irreversible credit.
- A soft receipt or a mempool sighting is not a confirmation.

## Pool operators

Leave `--confirmations` and `--min-confirm-age` at the safer defaults unless you are testing on a private chain. The previous defaults, 6 confirmations and 60 seconds, mature a DAG block in well under a minute.
