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
| `--chain-id-hex` | QSC mainnet | Pin the relay to this chain_id (hex). Overrides `QSC_WALLET_CHAIN_ID_HEX` |
| `--network-name` | `mainnet` / `custom` | Network name shown to the browser. Overrides `QSC_WALLET_NETWORK_NAME` |

### Chain pinning (relay)

The relay signs for exactly one chain, pinned by configuration. The default
pin is the QSC mainnet chain_id (82 bytes: configured
genesis_prev_headerhash || genesis header hash). Prepare and submit always
use the configured pin — never a chain_id claimed by the node or derived
from relay-local genesis files. The node API exposes no chain_id field, so
the relay derives the node's identity the way the node does
(`qsc.core.chainid`): `NodeInfo.network_id` (which the node sets to its
configured genesis_prev_headerhash) concatenated with genesis block 0's
`hash_header` from `GetBlockByNumber(0)`. Block 0's `hash_header_prev`
field is a different value on some networks (the tutorial devnet's is
`QSC Tutorial Devnet`) and is not part of the signing chain_id. The relay
refuses overview/prepare/submit with 502 when the derived identity does
not reproduce the pin, or when the node cannot produce its genesis. A successful check is
cached for 5 minutes. `GET /api/config` discloses the network name, the
pinned chain_id, and its SHA-256 fingerprint (first 16 hex chars); these
are public identity, not secrets. The node endpoint is still not disclosed.

The browser pins the same chain from local build-time config:
`static/assets/chain_config.js` sets `window.QSC_WALLET_CHAIN_ID` (empty =
mainnet). A devnet/testnet build must set it to the same chain_id hex the
relay is pinned to; the confirm screen shows the network label and chain
fingerprint, and a relay claiming a different chain disables sending. It
is an external file because the page CSP (`script-src 'self'`) blocks
inline scripts — an inline assignment in `index.html` would never run.

To serve a devnet/testnet node, pin that network explicitly — there is no
auto-detection:

```bash
QSC_WALLET_CHAIN_ID_HEX=<devnet chain_id hex> \
QSC_WALLET_NETWORK_NAME=devnet \
qsc-wallet-web --rpc-host 127.0.0.1 --rpc-port 19009 --port 8090
# or: qsc-wallet-web --chain-id-hex <hex> --network-name devnet ...
```

An invalid configured chain_id stops the relay at startup instead of
falling back to mainnet.

Relay transaction rules:

- Only envelope **v2** transfers are prepared and submitted; v1 (and any
  other version) is rejected on submit with 400.
- The fee must satisfy the node's rule `fee >= base_fee * signed_size`,
  sized over the signed transaction (signature per scheme + 64-byte
  txhash + protobuf overhead) and iterated to a fixed point, since raising
  the fee can grow its own varint. A user fee at/above the minimum is kept
  exactly; a lower or blank (0) fee is bumped to the minimum and shown on
  the confirm screen. The relay verifies the node-built transaction's
  recipient, amount, public key, message, master address, **fee, and
  nonce** against the request and refuses any substitution with 502.
- If `amount + fee` exceeds the balance, prepare returns 400
  `insufficient funds: ...` instead of a generic node error.
- Submit returns the txhash computed by the relay under the pinned
  chain_id; a node `SUBMITTED` reply with a missing or different txhash is
  refused with 502, not shown as success.
- Overview requires a canonical `Q` address (QIP-55 checksum verified for
  mixed case) and returns 502 — never a zero balance — when the balance
  read fails.

## Deploy

The production site runs on the Tencent host behind nginx with HTTPS.

```bash
bash deploy/deploy_tencent.sh relay   # sync the source and restart the relay
bash deploy/deploy_tencent.sh https   # set up nginx and the certificate
bash deploy/deploy_tencent.sh status  # show container status
bash deploy/deploy_tencent.sh logs    # show relay logs
```

The script reads host, user, and key path from `../QSC_deploy/deploy/host.env` and `QSC_TENCENT_*` environment variables. Do not commit those values.
`host.env` is a private, owner-written file and is sourced like the other
QSC_deploy tools (it holds shell expressions such as key paths); values
already set in the environment win. SSH host keys must be pinned in
`~/.ssh/known_hosts` (or `QSC_TENCENT_KNOWN_HOSTS`) before deploying; the
script refuses unpinned hosts.

## Wallet file format

- `QSCW2`: `base64("QSCW2" || salt(16) || nonce(12) || AES-256-GCM(hex seed) || tag(16))`.
  The key is PBKDF2-HMAC-SHA256 with 200000 rounds and the raw UTF-8
  passphrase, the same parameters as the Android wallet and the node, so a
  file made here opens in both. Reads also accept the 600000-round NFKC
  payloads written by an earlier web build. The format carries no parameters.
  The magic `QSCW2` is the GCM additional data.
- Legacy AES-CTR files from older exports are read only after an explicit
  warning (unauthenticated, weak KDF) and are re-encrypted as `QSCW2`.

The web app reads `QSCW2` and the legacy format. It does not read `QSCW3` files.

## PWA icons

The PNG icons are committed under `static/icons/`. To redraw them, run
`python3 scripts/generate_icons.py` (requires Pillow).

## Tests

```bash
node --test tests/test_qsc_core.js
PYTHONPATH=src:../QSC_node/src python -m pytest tests/test_app.py
```

## License

MIT
