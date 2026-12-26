# QSC Wallet Web

A mobile-first web wallet for Quantum Safe Coin (QSC). The keys stay in the browser. The server is a small relay that talks to a QSC node.

## What it does

- Creates a wallet from a 24-word BIP39 recovery phrase, with the same rules as the QSC Android wallet.
- Restores a wallet from 24 words, a key index, and an optional BIP39 passphrase.
- Imports a `wallet.json` file or a hex secret key.
- Encrypts the wallet in the browser with a passphrase (AES-256-GCM with PBKDF2-SHA256, format `QSCW2`).
- Shows balance, staked amount, node height, and transaction history.
- Signs transfers in the browser. The relay only prepares and sends them.
- Works in English and Chinese.

The server never receives the recovery phrase, the BIP39 passphrase, the
seed, or the secret key: creation and recovery derive keys locally in the
browser (`assets/qsc_core.js`, derivation rule V1, same as the Android
wallet), and there is no relay endpoint that accepts them. Before signing,
the browser decodes the relay-prepared transaction, checks recipient,
amount, fee cap, nonce, scheme, and public key against the user's intent,
and recomputes the signable hash; any mismatch refuses to sign.

Residual trust: the relay serves the wallet JavaScript, so a compromised
relay can ship key-stealing code on the next visit. Client-side derivation
and verification remove protocol trust, not code-delivery trust. Balance and
history are the node's word via the relay; confirm large incoming payments
independently.

## Layout

- `src/qsc_wallet_web/app.py`: the Flask relay. It calls the node gRPC API, derives addresses, and serves the static app.
- `src/qsc_wallet_web/static/`: the browser app.
  - `assets/app.js`: all app logic.
  - `assets/qsc_core.js`: local BIP39/QSC derivation, address binding, vault encryption, prepared-transaction verification.
  - `assets/bip39.js`: word list and checksum checks.
  - `assets/i18n.js`: Chinese text.
  - `sw.js`: service worker cache.
- `deploy/`: scripts to deploy to the Tencent host (`deploy_tencent.sh`), plus old wrapper scripts.
- `pyproject.toml`: Python package metadata.

## Requirements

- Python 3.10 or newer.
- The QSC node package, importable as `qsc`. Install it from the node checkout:
  `pip install -e ../QSC_node`
- A QSC node that accepts gRPC on port 19009.
- HTTPS for the browser page. WebCrypto does not work on plain HTTP.

## Run locally

```bash
pip install -e .
qsc-wallet-web --rpc-host 127.0.0.1 --rpc-port 19009 --port 8090
```

Then open `https://` or `http://localhost:8090/`. Browsers allow WebCrypto on `localhost`.

Options:

| Option | Default | Meaning |
| --- | --- | --- |
| `--rpc-host` | `127.0.0.1` | QSC node gRPC host |
| `--rpc-port` | `19009` | QSC node gRPC port |
| `--bind` | `127.0.0.1` | Address the relay listens on |
| `--port` | `8090` | Port the relay listens on |

## Deploy

The production site runs on the Tencent host behind nginx with HTTPS.

```bash
bash deploy/deploy_tencent.sh relay   # sync the source and restart the relay
bash deploy/deploy_tencent.sh https   # set up nginx and the certificate
bash deploy/deploy_tencent.sh status  # show container status
bash deploy/deploy_tencent.sh logs    # show relay logs
```

The script reads host, user, and key path from `../QSC_deploy/deploy/host.env` and `QSC_TENCENT_*` environment variables. Do not commit those values.
`host.env` is parsed as allowlisted `KEY=VALUE` data, never executed. SSH
host keys must be pinned in `~/.ssh/known_hosts` (or
`QSC_TENCENT_KNOWN_HOSTS`) before deploying; the script refuses unpinned
hosts.

## Wallet file format

- `QSCW2`: `base64("QSCW2" || salt(16) || nonce(12) || AES-256-GCM(hex seed) || tag(16))`.
  The key is PBKDF2-HMAC-SHA256 of the passphrase. New writes use 600000
  rounds; reads also accept the historical 200000 rounds. The format carries
  no parameters, so a newly written file will not open in a reader that only
  knows 200000 rounds until that reader is updated. The magic `QSCW2` is the
  GCM additional data.
- Legacy AES-CTR files from older exports are read only after an explicit
  warning (unauthenticated, weak KDF) and are re-encrypted as `QSCW2`.

The web app reads `QSCW2` and the legacy format. It does not read `QSCW3` files.

## Tests

```bash
node --test tests/test_qsc_core.js
PYTHONPATH=src:../QSC_node/src python -m pytest tests/test_app.py
```

## License

MIT
