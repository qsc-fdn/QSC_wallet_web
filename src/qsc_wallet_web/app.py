# coding=utf-8
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.
"""Mobile-first QSC web wallet relay.

The browser holds the keys and signs every transfer. This server does only
what a browser cannot do safely or at all:

* prepares the unsigned transaction through the node's public gRPC API,
* derives Q addresses from public keys (Keccak/SHAKE are not in WebCrypto),
* reads balances, node state and transaction history,
* pushes the signed transaction the browser returns.

Wallet creation and 24-word recovery happen entirely in the browser
(static/assets/qsc_core.js, derivation rule V1). There is deliberately no
endpoint that accepts or returns a mnemonic, passphrase, seed, or secret key.

Run:

    qsc-wallet-web --rpc-host 127.0.0.1 --rpc-port 19009

The node must accept gRPC on that address. The browser never talks to the node
directly; it only talks to this app.

Chain pinning: the relay signs for exactly one chain, pinned by configuration
(``--chain-id-hex`` / ``QSC_WALLET_CHAIN_ID_HEX``, defaulting to QSC mainnet).
Prepare/submit always use the configured pin, never a value claimed by the
node or derived from relay-local genesis files, and refuse to proceed when
the node's own genesis (``GetBlockByNumber(0)``) does not reproduce the pin.
Pointing the relay at a devnet/testnet therefore requires explicitly pinning
that network's chain_id; there is no auto-detection to fall back to.
"""
import argparse
import base64
import hashlib
import os
import threading
import time
from collections import deque
from pathlib import Path

import grpc
from flask import Flask, jsonify, request, send_from_directory
from waitress import serve
from werkzeug.exceptions import HTTPException

from qsc.core.txs.Transaction import (Transaction,
                                      scheme_tag_activation_height,
                                      tx_version_at)
from qsc.crypto.address import (address_from_pk as stateless_address_from_pk,
                                address_from_string, address_to_string)
from qsc.crypto.slhdsa import SCHEMES as SLHDSA_SCHEMES, \
    scheme_from_public_key, scheme_id
from qsc.generated import qsc_pb2, qsc_pb2_grpc

APP_VERSION = "0.1.0"
DEFAULT_RPC_HOST = "127.0.0.1"
DEFAULT_RPC_PORT = 19009
RPC_TIMEOUT = int(os.environ.get("QSC_RPC_TIMEOUT", "15"))
RPC_RETRIES = max(1, int(os.environ.get("QSC_RPC_RETRIES", "2")))
MAX_PAGE_ITEMS = 50
MAX_AMOUNT = 1 << 62

# QSC mainnet chain_id (82 bytes): genesis_prev_headerhash (the 50-byte
# "in the middle of every difficulty lies opportunity") concatenated with the
# genesis header hash d87c2551...0977f7, chain_id_activation_height 0. This
# is public network identity, not a secret; it is pinned here so the relay
# can never be talked into signing for another chain by its node.
MAINNET_CHAIN_ID_HEX = (
    "696e20746865206d6964646c65206f6620657665727920646966666963756c747920"
    "6c696573206f70706f7274756e697479"
    "d87c255152c7100a42ede40210c61c94574087fe48ec18e3dc7778af7a0977f7")
MAINNET_CHAIN_ID = bytes.fromhex(MAINNET_CHAIN_ID_HEX)
CHAIN_ID_ENV = "QSC_WALLET_CHAIN_ID_HEX"
NETWORK_NAME_ENV = "QSC_WALLET_NETWORK_NAME"
# How long a successful node-genesis check is trusted before re-verifying.
# Genesis is immutable, so this only bounds how long a node swapped behind
# the relay could go unnoticed; it also keeps the (rate-limited on the node)
# GetBlockByNumber call off the per-transaction path.
CHAIN_CHECK_TTL = 300
# Envelope v2 transaction hash is Keccak-512.
TXHASH_SIZE = 64
TX_VERSION_REQUIRED = 2


class NodeRefusal(Exception):
    """Refuse (502): node chain mismatch or substituted node transaction."""


def parse_chain_id(value):
    """Parse a configured chain_id (hex string or bytes), failing closed."""
    if isinstance(value, (bytes, bytearray)):
        chain_id = bytes(value)
    elif isinstance(value, str):
        text = value.strip()
        if text.lower().startswith("0x"):
            text = text[2:]
        try:
            chain_id = bytes.fromhex(text)
        except ValueError:
            raise ValueError("chain_id must be hex") from None
    else:
        raise ValueError("chain_id must be hex")
    if not 32 <= len(chain_id) <= 256:
        raise ValueError("chain_id must be 32-256 bytes")
    return chain_id


def resolve_chain_config(chain_id=None, network_name=None):
    """Configured pin: explicit argument, then environment, then mainnet.

    An invalid configured value raises instead of silently falling back to
    mainnet, which would sign for the wrong chain.
    """
    if chain_id is None:
        chain_id = os.environ.get(CHAIN_ID_ENV) or None
    pinned = MAINNET_CHAIN_ID if chain_id is None else parse_chain_id(chain_id)
    if network_name is None:
        network_name = os.environ.get(NETWORK_NAME_ENV) or None
    if network_name is None:
        network_name = "mainnet" if pinned == MAINNET_CHAIN_ID else "custom"
    network_name = str(network_name).strip()
    if (not network_name or len(network_name) > 32
            or not all(c.isalnum() or c in "-_" for c in network_name)):
        raise ValueError("invalid network name")
    return pinned, network_name


def chain_id_fingerprint(chain_id):
    """Short public fingerprint of a chain_id, for display/config."""
    return hashlib.sha256(bytes(chain_id)).hexdigest()[:16]

# RESOURCE_EXHAUSTED is the node asking for less load; retrying it (the old
# behaviour) amplifies exactly the overload it reports.
TRANSIENT_RPC = {grpc.StatusCode.DEADLINE_EXCEEDED,
                 grpc.StatusCode.UNAVAILABLE}

# Per-client request budgets (requests per minute). The relay is
# unauthenticated by design, so this is the only brake on using it as a
# free amplified proxy into the node API.
RATE_LIMITS = {
    "/api/config": 120,
    "/api/overview": 60,
    "/api/transfer/prepare": 20,
    "/api/transfer/submit": 20,
}

CREATE_SCHEMES = tuple(s for s in ("ml_dsa_44", "ml_dsa_65", "ml_dsa_87",
                                   "slh_dsa_sha2_256s")
                       if s in SLHDSA_SCHEMES)

STATIC_FILES = ("index.html", "manifest.webmanifest", "sw.js")
ASSET_CACHE = ("styles.css", "app.js", "i18n.js", "bip39.js", "qsc_core.js",
               "qsc_pq.js", "sphincs.js", "qrcode.js", "chain_config.js")


def rpc_call(fn, *args, **kwargs):
    """Run one node call, retrying only transient failures.

    Pass retries=1 for calls that must not be repeated (PushTransaction).
    """
    kwargs.setdefault("timeout", RPC_TIMEOUT)
    retries = kwargs.pop("retries", RPC_RETRIES)
    last = None
    for attempt in range(max(1, retries)):
        try:
            return fn(*args, **kwargs)
        except grpc.RpcError as exc:
            last = exc
            if exc.code() not in TRANSIENT_RPC:
                raise
            if attempt + 1 < retries:
                time.sleep(0.5 * (attempt + 1))
    raise last


def _parse_amount(value, field):
    """Amounts travel as decimal strings so >2^53 shor stays exact.

    Plain ints are accepted for compatibility; bools, floats, and
    non-digit strings are not.
    """
    if isinstance(value, bool):
        raise ValueError("%s must be an integer amount" % field)
    if isinstance(value, int):
        amount = value
    elif isinstance(value, str) and value.isdigit():
        amount = int(value)
    else:
        raise ValueError("%s must be an integer amount" % field)
    if amount < 0 or amount > MAX_AMOUNT:
        raise ValueError("%s is out of range" % field)
    return amount


def _decode_address(text):
    """Read a canonical Q address, verifying its QIP-55 checksum.

    Only the ``Q`` + 128-hex form is accepted: unprefixed hex, lowercase
    ``q``, and short (32-byte) forms are rejected, as is any mixed-case
    spelling whose casing does not match the checksum exactly. All-lower
    and all-upper hex carry no checksum and are accepted (the response is
    always re-encoded in canonical mixed case).
    """
    if not isinstance(text, str):
        raise ValueError("invalid address")
    return address_from_string(text.strip())


def _signed_tx_size(tx, signature_size):
    """Size of the transaction as it will exist once signed.

    The node's base-fee rule is ``fee >= base_fee * signed_size`` with the
    signature and transaction hash included, so fee sizing must account for
    both fields (plus their protobuf tag/length overhead), not just the
    unsigned body the node built.
    """
    pb = qsc_pb2.Transaction()
    pb.CopyFrom(tx.pbdata)
    pb.signature = bytes(signature_size)
    pb.transaction_hash = bytes(TXHASH_SIZE)
    return pb.ByteSize()


class _RateLimiter:
    """Per-key sliding-window limiter with bounded memory.

    Expired hits are pruned for the key being checked, and once the table
    grows past ``max_keys`` every key is swept and keys left empty are
    evicted, so one entry per (IP, path) is not kept forever.
    """

    def __init__(self, window=60, max_keys=10000):
        self.window = window
        self.max_keys = max_keys
        self.hits = {}
        self.lock = threading.Lock()

    def _prune(self, key, now):
        hits = self.hits.get(key)
        if hits is None:
            return None
        while hits and hits[0] <= now - self.window:
            hits.popleft()
        return hits

    def _evict_expired(self, now):
        for key in list(self.hits):
            if not self._prune(key, now):
                del self.hits[key]

    def allow(self, key, limit, now=None):
        now = time.monotonic() if now is None else now
        with self.lock:
            hits = self._prune(key, now)
            if hits is None:
                hits = self.hits[key] = deque()
            if len(hits) >= limit:
                return False
            hits.append(now)
            if len(self.hits) > self.max_keys:
                self._evict_expired(now)
            return True


def _qsc(shor):
    return "%.4f QSC" % (int(shor) / 1e9)


def _friendly_rpc(exc):
    code = exc.code() if isinstance(exc, grpc.RpcError) else None
    if code == grpc.StatusCode.UNAVAILABLE:
        return ("cannot reach the node. Check that the node is online and "
                "that its public gRPC API accepts connections.")
    if code == grpc.StatusCode.DEADLINE_EXCEEDED:
        return "the node did not answer in time"
    if code == grpc.StatusCode.PERMISSION_DENIED:
        return "the node refused this request"
    if code == grpc.StatusCode.RESOURCE_EXHAUSTED:
        return "the node is busy. Try again in a moment."
    return "the node call failed"


def _net_amount(tx, address):
    """Signed change of one address in a transaction, in shors."""
    amount = 0
    from_address = bytes(tx.addr_from)
    addresses_to = getattr(tx, "addrs_to", None)
    if addresses_to:
        if from_address == address:
            amount -= int(tx.total_amount) + int(tx.fee)
        for index, addr in enumerate(addresses_to):
            if bytes(addr) == address:
                amount += int(tx.amounts[index])
    else:
        to_address = getattr(tx, "addr_to", None)
        if to_address is not None and bytes(to_address) == address:
            amount += int(getattr(tx, "amount", 0))
        if from_address == address:
            amount -= int(tx.fee)
    return amount


def _history(stub, address, limit=20):
    request_pb = qsc_pb2.GetTransactionsByAddressReq(
        address=address, item_per_page=max(1, min(int(limit), MAX_PAGE_ITEMS)),
        page_number=1)
    resp = rpc_call(stub.GetTransactionsByAddress, request_pb)
    rows = []
    for detail in resp.transactions_detail:
        try:
            tx = Transaction.from_pbdata(detail.tx)
        except Exception:
            continue
        txhash = bytes(getattr(tx, "txhash", b"")).hex()
        if not txhash:
            continue
        incoming = any(bytes(addr) == address
                       for addr in getattr(tx, "addrs_to", []))
        if incoming:
            counterparty = bytes(getattr(tx, "addr_from", b""))
            if not counterparty:
                try:
                    counterparty = stateless_address_from_pk(bytes(tx.public_key))
                except Exception:
                    counterparty = b""
        else:
            tos = getattr(tx, "addrs_to", [])
            counterparty = bytes(tos[0]) if tos else b""
        rows.append({
            "hash": txhash,
            "direction": "in" if incoming else "out",
            "amount": _net_amount(tx, address),
            "counterparty": (address_to_string(counterparty)
                             if counterparty else ""),
            "timestamp": int(detail.timestamp),
            "confirmations": int(detail.confirmations),
            "block": int(detail.block_number),
        })
    rows.sort(key=lambda row: row["timestamp"], reverse=True)
    return rows


def _account_state(stub, address):
    request_pb = qsc_pb2.GetAddressStateReq(
        address=address, exclude_ots_bitfield=True,
        exclude_transaction_hashes=True)
    state = rpc_call(stub.GetOptimizedAddressState, request_pb).state
    return {
        "balance": int(state.balance),
        "nonce": int(state.nonce),
        "staked": int(getattr(state, "staked_balance", 0) or 0),
        "unbonding": int(getattr(state, "unbonding_balance", 0) or 0),
        "unbonding_height": int(getattr(state, "unbonding_height", 0) or 0),
        "pending_reward": int(getattr(state, "pending_reward", 0) or 0),
        "transaction_count": int(getattr(state, "transaction_hash_count", 0) or 0),
    }


def _node_status(stub):
    info = rpc_call(stub.GetNodeState, qsc_pb2.GetNodeStateReq()).info
    return {
        "height": int(info.block_height),
        "finalized_height": int(getattr(info, "finalized_height", 0) or 0),
        "base_fee": int(getattr(info, "base_fee", 0) or 0),
        "synced": int(info.state) == qsc_pb2.NodeInfo.SYNCED,
        "version": str(getattr(info, "version", "") or ""),
        "network_id": str(getattr(info, "network_id", "") or ""),
    }


def _name_signature_scheme(tx, pk, height):
    """Write the consensus scheme id into the transaction, as the node does."""
    scheme = scheme_from_public_key(pk)
    if scheme is None:
        raise ValueError("unsupported public key for signing")
    tx._data.signature_scheme = (scheme_id(scheme)
                                 if height >= scheme_tag_activation_height()
                                 else 0)
    return scheme


def create_app(stub, endpoint_text="127.0.0.1:19009", chain_id=None,
               network_name=None):
    # Raises on an invalid configured pin: fail closed at startup rather
    # than sign for an unintended chain.
    pinned_chain_id, pinned_network = resolve_chain_config(chain_id,
                                                           network_name)
    chain_check = {"verified_at": None}
    chain_check_lock = threading.Lock()

    def verify_node_chain():
        """Refuse unless the node's genesis reproduces the configured pin.

        The node API exposes no chain_id field, so the identity is
        derived the same way the node derives it (qsc.core.chainid):
        ``genesis_prev_headerhash || genesis_header_hash``. The first
        half is the node's configured ``genesis_prev_headerhash``, which
        the node reports as NodeInfo.network_id (qsc.core.qrlnode sets
        ``info.network_id = config.user.genesis_prev_headerhash``); the
        second is genesis block 0's ``hash_header`` via
        GetBlockByNumber(0). Block 0's ``hash_header_prev`` field is a
        different value (e.g. b"QSC Tutorial Devnet" on the tutorial
        devnet, whose signing chain_id still starts with the configured
        prev-headerhash) and must not be used here: pinning the true
        devnet chain_id was refused, and pinning prev||hash would have
        signed for a chain the node rejects. A node that cannot produce
        its genesis/network_id, or whose identity differs from the pin,
        is refused. Success is cached for CHAIN_CHECK_TTL.
        """
        now = time.monotonic()
        with chain_check_lock:
            verified_at = chain_check["verified_at"]
            if verified_at is not None and now - verified_at < CHAIN_CHECK_TTL:
                return
        try:
            resp = rpc_call(stub.GetBlockByNumber,
                            qsc_pb2.GetBlockByNumberReq(block_number=0))
            header = resp.block.header
            info = rpc_call(stub.GetNodeState,
                            qsc_pb2.GetNodeStateReq()).info
            network_id = str(getattr(info, "network_id", "") or "")
        except AttributeError:
            raise NodeRefusal(
                "node does not expose its genesis block") from None
        node_chain_id = network_id.encode() + bytes(header.hash_header)
        if (int(header.block_number) != 0 or not bytes(header.hash_header)
                or not network_id
                or node_chain_id != pinned_chain_id):
            raise NodeRefusal(
                "node chain does not match the configured network")
        with chain_check_lock:
            chain_check["verified_at"] = time.monotonic()

    here = Path(__file__).resolve().parent
    static_dir = here / "static"
    # Flask's own static route would take over /assets and answer 404 for the
    # files this app vets by name, so static handling is off and done below.
    app = Flask(__name__, static_folder=None)
    # Largest legitimate body is a signed SLH-DSA transfer (~45 KB base64).
    app.config.update(MAX_CONTENT_LENGTH=128 * 1024,
                      JSON_SORT_KEYS=False)
    app.json.ensure_ascii = False

    @app.get("/")
    def index():
        return send_from_directory(static_dir, "index.html", max_age=0)

    @app.get("/manifest.webmanifest")
    def manifest():
        return send_from_directory(static_dir, "manifest.webmanifest",
                                   mimetype="application/manifest+json",
                                   max_age=3600)

    @app.get("/sw.js")
    def service_worker():
        response = send_from_directory(static_dir, "sw.js",
                                       mimetype="application/javascript",
                                       max_age=0)
        response.headers["Service-Worker-Allowed"] = "/"
        return response

    @app.get("/assets/<path:name>")
    def asset(name):
        if name not in ASSET_CACHE:
            return jsonify({"error": "not found"}), 404
        # A short cache keeps an update from being served stale for a day.
        # The build-time chain pin is never cached: a stale pin after a
        # network switch would (fail-safely) disable sending.
        return send_from_directory(
            static_dir / "assets", name,
            max_age=0 if name == "chain_config.js" else 300)

    @app.get("/assets/icons/<path:name>")
    def icon(name):
        if not name.endswith((".png", ".svg")) or "/" in name or name.startswith("."):
            return jsonify({"error": "not found"}), 404
        return send_from_directory(static_dir / "icons", name, max_age=86400)

    @app.get("/api/config")
    def api_config():
        # The node endpoint is operator infrastructure; the browser does not
        # need it and it is not disclosed. The network name and chain_id are
        # public identity, disclosed so the browser can pin/display them.
        return jsonify({
            "version": APP_VERSION,
            "schemes": list(CREATE_SCHEMES),
            "network": pinned_network,
            "chain_id": pinned_chain_id.hex(),
            "chain_id_fingerprint": chain_id_fingerprint(pinned_chain_id),
        })

    @app.post("/api/overview")
    def api_overview():
        # POST body, not a query string: addresses must not land in proxy
        # and server access logs next to client IPs.
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "invalid request body"}), 400
        try:
            address = _decode_address(data.get("address", ""))
        except Exception:
            return jsonify({"error": "invalid address"}), 400
        try:
            # Balances from a node on another chain must not be presented
            # as this network's.
            verify_node_chain()
            node = _node_status(stub)
            account = _account_state(stub, address)
        except NodeRefusal:
            return jsonify({"error": "the node is on a different chain "
                                     "than this wallet is configured for"}), 502
        except Exception as exc:
            # Never mask a failed read as a zero balance.
            return jsonify({"error": _friendly_rpc(exc)}), 502
        warning = ""
        try:
            rows = _history(stub, address)
        except Exception as exc:
            rows = []
            warning = _friendly_rpc(exc)
        # Amounts as decimal strings: JSON numbers lose precision >2^53.
        account = {key: str(value) for key, value in account.items()}
        for row in rows:
            row["amount"] = str(row["amount"])
        payload = {
            "address": address_to_string(address),
            "network": pinned_network,
            "chain_id_fingerprint": chain_id_fingerprint(pinned_chain_id),
            "node": node,
            "account": account,
            "history": rows,
        }
        if warning:
            payload["warning"] = warning
        return jsonify(payload)

    @app.post("/api/transfer/prepare")
    def transfer_prepare():
        try:
            data = request.get_json(silent=True)
            if not isinstance(data, dict):
                raise ValueError("invalid request body")
            pk = bytes.fromhex(str(data.get("pk", "")).replace("0x", ""))
            scheme = scheme_from_public_key(pk)
            if scheme is None:
                raise ValueError("unsupported public key size")
            signature_size = SLHDSA_SCHEMES[scheme].SIGNATURE_SIZE
            to_addr = address_from_string(str(data.get("to", "")))
            amount = _parse_amount(data.get("amount", 0), "amount")
            fee = _parse_amount(data.get("fee", 0), "fee")
            if amount <= 0:
                raise ValueError("amount must be positive")
            from_addr = stateless_address_from_pk(pk)
            given_from = data.get("from")
            if given_from and address_from_string(str(given_from)) != from_addr:
                raise ValueError("from address does not match the public key")

            # Pin first: never prepare a signature for a node on another
            # chain, and always sign for the configured pin below.
            verify_node_chain()
            info = rpc_call(stub.GetNodeState, qsc_pb2.GetNodeStateReq()).info
            if int(info.state) != qsc_pb2.NodeInfo.SYNCED:
                return jsonify({"error": "the node is not synced yet"}), 503
            height = int(info.block_height) + 1
            if tx_version_at(height) != TX_VERSION_REQUIRED:
                return jsonify(
                    {"error": "transaction envelope v2 is not active yet"}), 503
            base_fee = int(getattr(info, "base_fee", 0) or 0)
            state = rpc_call(stub.GetAddressState,
                             qsc_pb2.GetAddressStateReq(address=from_addr)).state
            balance = int(state.balance)
            expected_nonce = int(state.nonce) + 1

            def build(requested_fee):
                req = qsc_pb2.TransferCoinsReq(
                    master_addr=b"", addresses_to=[to_addr], amounts=[amount],
                    fee=requested_fee, message_data=b"", xmss_pk=pk)
                resp = rpc_call(stub.TransferCoins, req)
                built = Transaction.from_pbdata(
                    resp.extended_transaction_unsigned.tx)
                built._data.version = TX_VERSION_REQUIRED
                _name_signature_scheme(built, pk, height)
                # The node builds the unsigned tx; verify it is exactly the
                # transfer that was asked for -- fee and nonce included --
                # before handing it to the browser (which verifies again
                # before signing). A substituted fee is refused, not
                # passed through for the browser cap to catch.
                if (bytes(built.master_addr) or bytes(built.PK) != pk
                        or [bytes(a) for a in built.addrs_to] != [to_addr]
                        or [int(a) for a in built.amounts] != [amount]
                        or bytes(built.message_data)
                        or int(built.fee) != requested_fee
                        or int(built.nonce) not in (0, expected_nonce)):
                    raise NodeRefusal(
                        "the node returned a different transaction")
                built._data.nonce = expected_nonce
                if int(built.nonce) != expected_nonce:
                    raise NodeRefusal(
                        "the node returned a different transaction")
                return built

            # Fee fixed point: the node requires fee >= base_fee *
            # signed_size, and raising the fee can itself grow the signed
            # size (fee varint), so iterate until the fee covers the size
            # of the transaction that carries it. A user fee already at or
            # above the minimum is kept exactly; a lower one (including
            # the blank-fee 0) is bumped to the minimum, which the browser
            # shows on the confirm screen.
            requested_fee = fee
            tx = None
            signed_size = 0
            for _attempt in range(8):
                if requested_fee > MAX_AMOUNT:
                    return jsonify({"error":
                                    "insufficient funds: the minimum fee "
                                    "alone exceeds any payable amount"}), 400
                tx = build(requested_fee)
                signed_size = _signed_tx_size(tx, signature_size)
                required_fee = base_fee * signed_size
                if requested_fee >= required_fee:
                    break
                requested_fee = required_fee
            else:
                return jsonify(
                    {"error": "could not size the transaction fee"}), 502
            if int(tx.fee) != requested_fee or int(tx.fee) < base_fee * signed_size:
                return jsonify(
                    {"error": "the node returned a different transaction"}), 502
            if amount + int(tx.fee) > balance:
                return jsonify({"error":
                                "insufficient funds: amount + fee is %d shor "
                                "but the balance is %d shor"
                                % (amount + int(tx.fee), balance)}), 400
            signable = tx.get_signable_hash(pinned_chain_id)
            return jsonify({
                "tx": base64.b64encode(tx.pbdata.SerializeToString()).decode("ascii"),
                "hash": signable.hex(),
                "chain_id": pinned_chain_id.hex(),
                "network": pinned_network,
                "chain_id_fingerprint": chain_id_fingerprint(pinned_chain_id),
                "height": height,
                "from": address_to_string(from_addr),
                "nonce": str(int(tx.nonce)),
                "fee": str(int(tx.fee)),
                "size": int(tx.size),
                "signed_size": signed_size,
                "base_fee": str(base_fee),
                "balance": str(balance),
            })
        except HTTPException:
            raise
        except NodeRefusal as exc:
            return jsonify({"error": str(exc)}), 502
        except Exception as exc:
            if isinstance(exc, grpc.RpcError):
                return jsonify({"error": _friendly_rpc(exc)}), 502
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/transfer/submit")
    def transfer_submit():
        try:
            data = request.get_json(silent=True)
            if not isinstance(data, dict):
                raise ValueError("invalid request body")
            pb = qsc_pb2.Transaction()
            pb.ParseFromString(base64.b64decode(
                str(data.get("tx", "")), validate=True))
            tx = Transaction.from_pbdata(pb)
            # Only plain v2 transfers this wallet prepared may be relayed.
            # The v1 (SHA-256) envelope is a downgrade at current height
            # and is rejected here, not left for the node to sort out.
            if tx.type != "transfer" or bytes(tx.master_addr):
                raise ValueError("only transfer transactions can be submitted")
            if int(tx.version) != TX_VERSION_REQUIRED:
                raise ValueError(
                    "only transaction envelope v2 can be submitted")
            scheme = scheme_from_public_key(bytes(tx.PK))
            if scheme is None:
                raise ValueError("unsupported public key")
            if int(tx.signature_scheme) != scheme_id(scheme):
                raise ValueError("signature scheme does not match the public key")
            signature = bytes.fromhex(
                str(data.get("signature", "")).replace("0x", ""))
            if len(signature) != SLHDSA_SCHEMES[scheme].SIGNATURE_SIZE:
                raise ValueError("invalid signature length")
            if bytes(tx.signature) and bytes(tx.signature) != signature:
                raise ValueError("transaction already carries a signature")
            tx._data.signature = signature
            # Same pin as prepare: never push a signature bound to another
            # chain through a node that is not on the configured chain.
            verify_node_chain()
            txhash = tx.generate_txhash(pinned_chain_id)
            if len(txhash) != TXHASH_SIZE:
                raise ValueError("unexpected transaction hash size")
            tx._data.transaction_hash = txhash
            # No retry: a repeated push of the same signed tx is at best
            # noise and at worst a duplicate-submission confusion.
            resp = rpc_call(stub.PushTransaction,
                            qsc_pb2.PushTransactionReq(
                                transaction_signed=tx.pbdata),
                            retries=1)
            code = qsc_pb2.PushTransactionResp.ResponseCode.Name(resp.error_code)
            # Report the txhash computed here under the pin, never the
            # node's claim alone: a SUBMITTED reply whose hash is missing
            # or different is not a success the browser may display.
            if code == "SUBMITTED" and bytes(resp.tx_hash) != txhash:
                return jsonify(
                    {"error": "the node returned an unexpected txhash"}), 502
            return jsonify({
                "code": code,
                "description": resp.error_description,
                "txhash": txhash.hex(),
                "submitted": code == "SUBMITTED",
                "network": pinned_network,
                "chain_id_fingerprint": chain_id_fingerprint(pinned_chain_id),
            })
        except HTTPException:
            raise
        except NodeRefusal as exc:
            return jsonify({"error": str(exc)}), 502
        except Exception as exc:
            if isinstance(exc, grpc.RpcError):
                return jsonify({"error": _friendly_rpc(exc)}), 502
            return jsonify({"error": str(exc)}), 400

    rate_limiter = _RateLimiter()
    app.rate_limiter = rate_limiter
    trust_proxy = os.environ.get("QSC_TRUST_PROXY") == "1"

    def client_key():
        # Only honour X-Forwarded-For when the operator says a trusted
        # proxy (which overwrites the header) sits in front of the relay.
        if trust_proxy:
            # The trusted proxy writes X-Forwarded-For: $remote_addr (the
            # client it saw). Take the rightmost entry, so a header value
            # sent by the client can never pick someone else's bucket.
            forwarded = request.headers.get("X-Forwarded-For", "")
            if forwarded:
                return forwarded.split(",")[-1].strip()
        return request.remote_addr or "unknown"

    @app.before_request
    def protect_api():
        if not request.path.startswith("/api/"):
            return None
        # CSRF check before rate counting: cross-site posts from a victim
        # browser must not burn the victim's rate budget.
        if request.method == "POST":
            # A custom header makes cross-site form posts fail. The API has no
            # cookies or sessions, so a CSRF token would add nothing.
            if request.headers.get("X-QSC-Wallet") != "1":
                return jsonify({"error": "missing request header"}), 403
        limit = RATE_LIMITS.get(request.path, 60)
        if not rate_limiter.allow((client_key(), request.path), limit):
            return jsonify(
                {"error": "too many requests. Try again shortly."}), 429
        return None

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), payment=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; "
            "style-src 'self' "
            "'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
            "font-src 'self'; manifest-src 'self'; worker-src 'self'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
            "object-src 'none'")
        if request.path.startswith("/api/") or request.path == "/":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(413)
    def too_large(_error):
        return jsonify({"error": "request body is too large"}), 413

    return app


def parse_arguments(argv=None):
    parser = argparse.ArgumentParser(
        description="Mobile-first QSC wallet (keys stay in the browser)")
    parser.add_argument("--rpc-host", default=DEFAULT_RPC_HOST)
    parser.add_argument("--rpc-port", type=int, default=DEFAULT_RPC_PORT)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument(
        "--chain-id-hex", default=None,
        help="pin the relay to this chain_id (hex); default is QSC "
             "mainnet, or $QSC_WALLET_CHAIN_ID_HEX. Required to serve a "
             "devnet/testnet node.")
    parser.add_argument(
        "--network-name", default=None,
        help="network name shown to the browser (default: mainnet for "
             "the mainnet pin, otherwise custom; or "
             "$QSC_WALLET_NETWORK_NAME)")
    return parser.parse_args(argv)


def main():
    args = parse_arguments()
    from qsc.core.misc.grpc_config import channel
    channel = channel("%s:%d" % (args.rpc_host, args.rpc_port))
    try:
        app = create_app(
            qsc_pb2_grpc.PublicAPIStub(channel),
            endpoint_text="%s:%d" % (args.rpc_host, args.rpc_port),
            chain_id=args.chain_id_hex, network_name=args.network_name)
    except ValueError as exc:
        raise SystemExit("invalid chain configuration: %s" % exc) from None
    if args.bind not in ("127.0.0.1", "::1", "localhost"):
        print("warning: binding %s exposes the relay on plain HTTP; "
              "put it behind HTTPS" % args.bind)
    serve(app, host=args.bind, port=args.port, threads=8,
          connection_limit=100, channel_timeout=30)


if __name__ == "__main__":
    main()
