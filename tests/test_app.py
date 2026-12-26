"""Relay tests. Need the QSC node package importable (same requirement as
running the relay); skipped when it is not installed.

Run: PYTHONPATH=src:../QSC_node/src python -m pytest tests/test_app.py
"""
import base64
import hashlib

import grpc
import pytest

pytest.importorskip("qsc.generated.qsc_pb2")
pytest.importorskip("flask")

from qsc.core.txs.TransferTransaction import TransferTransaction  # noqa: E402
from qsc.crypto import bip39  # noqa: E402
from qsc.crypto.address import address_to_string  # noqa: E402
from qsc.crypto.bip39_derivation import derive_keypair  # noqa: E402
from qsc.crypto.slhdsa import SCHEMES as SLHDSA_SCHEMES  # noqa: E402
from qsc.generated import qsc_pb2  # noqa: E402

from qsc_wallet_web.app import (MAINNET_CHAIN_ID, MAINNET_CHAIN_ID_HEX,  # noqa: E402
                                _RateLimiter, _parse_amount, _signed_tx_size,
                                chain_id_fingerprint, create_app,
                                parse_arguments)

PHRASE = bip39.entropy_to_mnemonic(bytes(32))
KEY = derive_keypair(PHRASE, "ml_dsa_44", 0, "")
TO = bytes(range(64))
SIG_SIZE = SLHDSA_SCHEMES["ml_dsa_44"].SIGNATURE_SIZE
# 82 bytes like mainnet: 50-byte configured genesis_prev_headerhash
# (reported by the node as network_id, so it must be UTF-8) || 32-byte
# genesis header hash.
DEVNET_CHAIN_ID = (b"qsc-devnet-test-" * 4)[:50] + bytes(range(32))
BALANCE = 10 ** 18


class FakeStub:
    """Node stub that builds the requested transfer like TransferCoins.

    Like a real node it reports ``network_id`` = the configured
    genesis_prev_headerhash (the first half of ``chain_id``) and genesis
    block 0's ``hash_header`` = the second half, so the relay's chain
    pinning passes by default. Block 0's ``hash_header_prev`` is a
    different value, as on the tutorial devnet (b"QSC Tutorial Devnet"),
    and is not part of the signing chain_id.
    """

    def __init__(self, substitute=False, mutate=None, base_fee=1,
                 balance=BALANCE, chain_id=MAINNET_CHAIN_ID,
                 genesis=True, push_txhash="ok", fail=None,
                 genesis_prev=b"QSC Tutorial Devnet", network_id=None):
        self.substitute = substitute
        self.mutate = mutate
        self.base_fee = base_fee
        self.balance = balance
        self.chain_id = chain_id
        self.genesis = genesis
        self.push_txhash = push_txhash
        self.fail = fail
        self.genesis_prev = genesis_prev
        self.network_id = network_id
        self.pushed = None
        self.push_calls = 0

    def _maybe_fail(self, name):
        if self.fail == name:
            raise grpc.RpcError("secret-node-detail")

    def GetBlockByNumber(self, req, timeout=None):
        self._maybe_fail("GetBlockByNumber")
        resp = qsc_pb2.GetBlockByNumberResp()
        if self.genesis and int(req.block_number) == 0:
            header = resp.block.header
            header.block_number = 0
            header.hash_header_prev = self.genesis_prev
            header.hash_header = self.chain_id[-32:]
        return resp

    def GetNodeState(self, req, timeout=None):
        self._maybe_fail("GetNodeState")
        info = qsc_pb2.NodeInfo(block_height=20000, base_fee=self.base_fee)
        info.state = qsc_pb2.NodeInfo.SYNCED
        info.network_id = (self.chain_id[:-32].decode()
                           if self.network_id is None else self.network_id)
        return qsc_pb2.GetNodeStateResp(info=info)

    def TransferCoins(self, req, timeout=None):
        self._maybe_fail("TransferCoins")
        to = bytes([9]) * 64 if self.substitute else bytes(req.addresses_to[0])
        fee = int(req.fee)
        if self.mutate == "fee_inflate":
            fee += 10 ** 9
        tx = TransferTransaction.create(
            [to], [int(req.amounts[0])], b"", fee, bytes(req.xmss_pk))
        if self.mutate == "nonce":
            tx._data.nonce = 999
        resp = qsc_pb2.TransferCoinsResp()
        resp.extended_transaction_unsigned.tx.CopyFrom(tx.pbdata)
        return resp

    def GetAddressState(self, req, timeout=None):
        self._maybe_fail("GetAddressState")
        resp = qsc_pb2.GetAddressStateResp()
        resp.state.balance = self.balance
        resp.state.nonce = 6
        return resp

    def GetOptimizedAddressState(self, req, timeout=None):
        self._maybe_fail("GetOptimizedAddressState")
        resp = qsc_pb2.GetAddressStateResp()
        resp.state.balance = self.balance
        resp.state.nonce = 6
        return resp

    def GetTransactionsByAddress(self, req, timeout=None):
        self._maybe_fail("GetTransactionsByAddress")
        return qsc_pb2.GetTransactionsByAddressResp()

    def PushTransaction(self, req, timeout=None):
        self.push_calls += 1
        self.pushed = req.transaction_signed
        resp = qsc_pb2.PushTransactionResp()
        resp.error_code = qsc_pb2.PushTransactionResp.SUBMITTED
        if self.push_txhash == "ok":
            resp.tx_hash = bytes(req.transaction_signed.transaction_hash)
        elif self.push_txhash == "wrong":
            resp.tx_hash = bytes.fromhex("deadbeef" * 16)
        # "empty" leaves tx_hash unset.
        return resp


def make_client(stub=None, **app_kwargs):
    app = create_app(stub or FakeStub(), **app_kwargs)
    app.config["TESTING"] = True
    return app.test_client()


@pytest.fixture()
def client():
    return make_client()


HEADERS = {"X-QSC-Wallet": "1"}


def test_no_seed_endpoints(client):
    for path in ("/api/wallet/create", "/api/wallet/recover",
                 "/api/wallet/address-from-pk"):
        resp = client.post(path, json={"mnemonic": PHRASE}, headers=HEADERS)
        assert resp.status_code == 404, path


def test_config_does_not_disclose_endpoint(client):
    resp = client.get("/api/config")
    assert resp.status_code == 200
    assert "endpoint" not in resp.get_json()


def test_config_discloses_pinned_network_and_fingerprint(client):
    data = client.get("/api/config").get_json()
    assert data["network"] == "mainnet"
    assert data["chain_id"] == MAINNET_CHAIN_ID_HEX
    assert len(bytes.fromhex(data["chain_id"])) == 82
    assert data["chain_id_fingerprint"] == chain_id_fingerprint(
        MAINNET_CHAIN_ID)
    assert data["chain_id_fingerprint"] == hashlib.sha256(
        MAINNET_CHAIN_ID).hexdigest()[:16]


def test_parse_amount_exact_and_strict():
    assert _parse_amount("9007199254740993", "amount") == 9007199254740993
    assert _parse_amount(5, "amount") == 5
    for bad in (True, 1.5, "1.5", "-1", "1e9", None, ""):
        with pytest.raises(ValueError):
            _parse_amount(bad, "amount")


def _prepare(client, **overrides):
    body = {
        "pk": KEY.pk.hex(),
        "from": KEY.qaddress,
        "to": "Q" + TO.hex(),
        "amount": "9007199254740993",
        "fee": "5000",
    }
    body.update(overrides)
    return client.post("/api/transfer/prepare", json=body, headers=HEADERS)


def _prepared_tx(data):
    return TransferTransaction.from_pbdata(
        qsc_pb2.Transaction.FromString(base64.b64decode(data["tx"])))


def test_prepare_returns_chain_id_and_string_amounts(client):
    resp = _prepare(client)
    assert resp.status_code == 200, resp.get_json()
    data = resp.get_json()
    # Exactly the pinned mainnet chain_id, not a node/local-genesis claim.
    assert data["chain_id"] == MAINNET_CHAIN_ID_HEX
    assert data["network"] == "mainnet"
    assert data["nonce"] == "7"
    assert data["fee"] == "5000"
    assert isinstance(data["balance"], str)
    tx = _prepared_tx(data)
    assert [int(a) for a in tx.amounts] == [9007199254740993]
    assert tx.version == 2
    assert tx.signature_scheme == 3
    # Signable hash is bound to the pin.
    assert data["hash"] == tx.get_signable_hash(MAINNET_CHAIN_ID).hex()


def test_prepare_rejects_float_amount(client):
    resp = _prepare(client, amount=1.5)
    assert resp.status_code == 400


def test_prepare_refuses_substituted_node_tx():
    resp = _prepare(make_client(FakeStub(substitute=True)))
    assert resp.status_code == 502


def test_submit_validates_signature_length(client):
    prepared = _prepare(client).get_json()
    resp = client.post("/api/transfer/submit",
                       json={"tx": prepared["tx"], "signature": "abcd"},
                       headers=HEADERS)
    assert resp.status_code == 400


def test_overview_post_and_string_amounts(client):
    resp = client.post("/api/overview", json={"address": KEY.qaddress},
                       headers=HEADERS)
    assert resp.status_code == 200, resp.get_json()
    assert resp.get_json()["account"]["balance"] == str(BALANCE)
    assert client.get("/api/overview").status_code in (404, 405)


def test_rate_limit(client):
    for _ in range(20):
        assert _prepare(client).status_code == 200
    assert _prepare(client).status_code == 429


# ---------- chain pinning ----------

def test_prepare_refuses_node_on_other_chain():
    stub = FakeStub(chain_id=DEVNET_CHAIN_ID)
    resp = _prepare(make_client(stub))
    assert resp.status_code == 502
    assert "does not match" in resp.get_json()["error"]


def test_overview_refuses_node_on_other_chain():
    client = make_client(FakeStub(chain_id=DEVNET_CHAIN_ID))
    resp = client.post("/api/overview", json={"address": KEY.qaddress},
                       headers=HEADERS)
    assert resp.status_code == 502
    assert "account" not in resp.get_json()


def test_prepare_refuses_node_without_genesis():
    resp = _prepare(make_client(FakeStub(genesis=False)))
    assert resp.status_code == 502


def test_node_chain_uses_network_id_not_genesis_prev_field():
    # Regression (devnet e2e): block 0 hash_header_prev is
    # b"QSC Tutorial Devnet" while the signing chain_id starts with the
    # configured genesis_prev_headerhash reported as network_id. Deriving
    # prev||hash refused the true devnet pin (502) and would have accepted
    # a pin the node rejects signatures for.
    stub = FakeStub(chain_id=DEVNET_CHAIN_ID,
                    genesis_prev=b"QSC Tutorial Devnet")
    client = make_client(stub, chain_id=DEVNET_CHAIN_ID.hex(),
                         network_name="devnet")
    assert _prepare(client).status_code == 200
    # The prev||hash value is not this node's chain and must be refused.
    prev_pin = b"QSC Tutorial Devnet" + DEVNET_CHAIN_ID[-32:]
    client = make_client(FakeStub(chain_id=DEVNET_CHAIN_ID),
                         chain_id=prev_pin.hex(), network_name="devnet")
    assert _prepare(client).status_code == 502


def test_node_chain_refused_when_network_id_differs_despite_prev():
    # A genesis prev field matching the pin prefix does not make the node
    # be on the pinned chain if its configured network_id differs.
    stub = FakeStub(genesis_prev=MAINNET_CHAIN_ID[:-32],
                    network_id="some-other-network")
    assert _prepare(make_client(stub)).status_code == 502


def test_devnet_override_via_config_only():
    stub = FakeStub(chain_id=DEVNET_CHAIN_ID)
    client = make_client(stub, chain_id=DEVNET_CHAIN_ID.hex(),
                         network_name="devnet")
    assert client.get("/api/config").get_json()["network"] == "devnet"
    resp = _prepare(client)
    assert resp.status_code == 200, resp.get_json()
    assert resp.get_json()["chain_id"] == DEVNET_CHAIN_ID.hex()
    assert resp.get_json()["network"] == "devnet"


def test_devnet_override_via_env(monkeypatch):
    monkeypatch.setenv("QSC_WALLET_CHAIN_ID_HEX", DEVNET_CHAIN_ID.hex())
    monkeypatch.setenv("QSC_WALLET_NETWORK_NAME", "devnet")
    client = make_client(FakeStub(chain_id=DEVNET_CHAIN_ID))
    assert client.get("/api/config").get_json()["chain_id"] == \
        DEVNET_CHAIN_ID.hex()
    # A mainnet node is now the mismatch.
    mainnet_client = make_client(FakeStub())
    assert _prepare(mainnet_client).status_code == 502


def test_invalid_chain_config_fails_closed(monkeypatch):
    with pytest.raises(ValueError):
        create_app(FakeStub(), chain_id="zz")
    with pytest.raises(ValueError):
        create_app(FakeStub(), chain_id="abcd")  # too short
    monkeypatch.setenv("QSC_WALLET_CHAIN_ID_HEX", "not-hex")
    with pytest.raises(ValueError):
        create_app(FakeStub())


def test_cli_chain_id_arg():
    args = parse_arguments(["--chain-id-hex", DEVNET_CHAIN_ID.hex(),
                            "--network-name", "devnet"])
    assert args.chain_id_hex == DEVNET_CHAIN_ID.hex()
    assert args.network_name == "devnet"
    assert parse_arguments([]).chain_id_hex is None


def test_submit_refuses_node_on_other_chain():
    stub = FakeStub()
    client = make_client(stub)
    prepared = _prepare(client).get_json()
    stub.chain_id = DEVNET_CHAIN_ID
    # Fresh app (chain-check cache is per app) against the swapped node.
    client2 = make_client(stub)
    resp = client2.post(
        "/api/transfer/submit",
        json={"tx": prepared["tx"], "signature": bytes(SIG_SIZE).hex()},
        headers=HEADERS)
    assert resp.status_code == 502
    assert stub.push_calls == 0


# ---------- fee sizing / verification ----------

@pytest.mark.parametrize("base_fee", [1, 7, 1000, 10 ** 6])
def test_default_fee_meets_signed_tx_base_fee(base_fee):
    client = make_client(FakeStub(base_fee=base_fee))
    resp = _prepare(client, amount="1000000", fee="0")
    assert resp.status_code == 200, resp.get_json()
    data = resp.get_json()
    tx = _prepared_tx(data)
    signed_size = _signed_tx_size(tx, SIG_SIZE)
    assert data["signed_size"] == signed_size
    # Fixed point: fee covers base_fee * signed size exactly (signature
    # and txhash overhead included), not the old unsigned-size estimate.
    assert int(data["fee"]) == base_fee * signed_size
    assert int(data["fee"]) >= base_fee * (data["size"] + SIG_SIZE)


def test_user_fee_above_minimum_kept_exactly(client):
    resp = _prepare(client, amount="1000", fee="999999")
    assert resp.status_code == 200
    assert resp.get_json()["fee"] == "999999"


def test_user_fee_below_minimum_bumped_to_signed_minimum(client):
    resp = _prepare(client, amount="1000", fee="10")
    assert resp.status_code == 200
    data = resp.get_json()
    assert int(data["fee"]) == data["signed_size"]  # base_fee == 1


def test_prepare_refuses_node_inflated_fee():
    resp = _prepare(make_client(FakeStub(mutate="fee_inflate")))
    assert resp.status_code == 502


def test_prepare_refuses_node_substituted_nonce():
    resp = _prepare(make_client(FakeStub(mutate="nonce")))
    assert resp.status_code == 502


# ---------- insufficient funds ----------

def test_insufficient_funds_clear_400_not_502():
    client = make_client(FakeStub(balance=1000, base_fee=0))
    resp = _prepare(client, amount="900", fee="200")
    assert resp.status_code == 400
    assert "insufficient funds" in resp.get_json()["error"]


def test_amount_plus_fee_exactly_balance_ok():
    client = make_client(FakeStub(balance=1100, base_fee=0))
    resp = _prepare(client, amount="900", fee="200")
    assert resp.status_code == 200, resp.get_json()
    resp = _prepare(client, amount="901", fee="200")
    assert resp.status_code == 400
    assert "insufficient funds" in resp.get_json()["error"]


def test_insufficient_funds_after_fee_bump():
    # Balance covers the amount alone but not amount + bumped minimum fee.
    client = make_client(FakeStub(balance=10 ** 6, base_fee=1000))
    resp = _prepare(client, amount="999999", fee="0")
    assert resp.status_code == 400
    assert "insufficient funds" in resp.get_json()["error"]


# ---------- overview address / errors ----------

def _overview(client, address):
    return client.post("/api/overview", json={"address": address},
                       headers=HEADERS)


def test_overview_rejects_noncanonical_addresses(client):
    good = KEY.qaddress
    bad_checksum = good[:2] + (good[2].swapcase()
                               if good[2].isalpha() else "a") + good[3:]
    cases = ["ab" * 32, good[1:], "q" + good[1:], "Q" + "00" * 63, "",
             "Q" + "zz" * 64]
    if bad_checksum[1:] not in (bad_checksum[1:].lower(),
                                bad_checksum[1:].upper()):
        cases.append(bad_checksum)
    for address in cases:
        assert _overview(client, address).status_code == 400, address


def test_overview_accepts_unchecksummed_and_returns_canonical(client):
    lower = "Q" + KEY.qaddress[1:].lower()
    resp = _overview(client, lower)
    assert resp.status_code == 200, resp.get_json()
    assert resp.get_json()["address"] == KEY.qaddress
    assert resp.get_json()["address"] == address_to_string(
        bytes.fromhex(KEY.qaddress[1:]))


def test_overview_balance_error_is_502_not_zero():
    client = make_client(FakeStub(fail="GetOptimizedAddressState"))
    resp = _overview(client, KEY.qaddress)
    assert resp.status_code == 502
    assert "account" not in (resp.get_json() or {})


@pytest.mark.parametrize("path", ["/api/overview", "/api/transfer/prepare",
                                  "/api/transfer/submit"])
def test_oversized_body_is_413(client, path):
    resp = client.post(path, data=b'{"x":"' + b"a" * (200 * 1024) + b'"}',
                       content_type="application/json", headers=HEADERS)
    assert resp.status_code == 413


# ---------- rate limiting / CSRF ordering ----------

def test_csrf_failures_do_not_consume_rate_budget(client):
    for _ in range(30):
        resp = client.post("/api/transfer/prepare", json={})
        assert resp.status_code == 403
    # Prepare budget (20/min) is untouched by the CSRF failures.
    assert _prepare(client).status_code == 200


def test_trust_proxy_uses_rightmost_forwarded_for(monkeypatch):
    monkeypatch.setenv("QSC_TRUST_PROXY", "1")
    client = make_client()
    resp = client.get("/api/config", headers={"X-Forwarded-For": "9.9.9.9, 1.2.3.4"})
    assert resp.status_code == 200
    keys = list(client.application.rate_limiter.hits)
    assert ("1.2.3.4", "/api/config") in keys
    assert ("9.9.9.9", "/api/config") not in keys


def test_trust_proxy_off_ignores_forwarded_for(monkeypatch):
    monkeypatch.delenv("QSC_TRUST_PROXY", raising=False)
    client = make_client()
    resp = client.get("/api/config", headers={"X-Forwarded-For": "1.2.3.4"})
    assert resp.status_code == 200
    keys = list(client.application.rate_limiter.hits)
    assert ("1.2.3.4", "/api/config") not in keys


def test_rate_limiter_evicts_expired_keys():
    limiter = _RateLimiter(window=60, max_keys=3)
    for i in range(3):
        assert limiter.allow(("10.0.0.%d" % i, "/api/overview"), 60, now=0)
    assert len(limiter.hits) == 3
    # A later request past the window sweeps the expired keys out.
    assert limiter.allow(("10.0.0.9", "/api/overview"), 60, now=61)
    assert list(limiter.hits) == [("10.0.0.9", "/api/overview")]


def test_rate_limiter_window_and_limit():
    limiter = _RateLimiter(window=60)
    assert limiter.allow("k", 2, now=0)
    assert limiter.allow("k", 2, now=1)
    assert not limiter.allow("k", 2, now=2)
    assert limiter.allow("k", 2, now=61)


# ---------- submit version / txhash ----------

def _submit(client, tx_b64, signature=None):
    return client.post(
        "/api/transfer/submit",
        json={"tx": tx_b64,
              "signature": (signature or bytes(SIG_SIZE)).hex()},
        headers=HEADERS)


def _mutated_prepared(client, **fields):
    prepared = _prepare(client).get_json()
    pb = qsc_pb2.Transaction.FromString(base64.b64decode(prepared["tx"]))
    for name, value in fields.items():
        setattr(pb, name, value)
    return base64.b64encode(pb.SerializeToString()).decode("ascii")


@pytest.mark.parametrize("version", [0, 1, 3, 99])
def test_submit_rejects_non_v2_envelope(version):
    stub = FakeStub()
    client = make_client(stub)
    resp = _submit(client, _mutated_prepared(client, version=version))
    assert resp.status_code == 400
    assert "v2" in resp.get_json()["error"]
    assert stub.push_calls == 0


def test_submit_v2_returns_computed_txhash():
    stub = FakeStub()
    client = make_client(stub)
    prepared = _prepare(client).get_json()
    signature = bytes([7]) * SIG_SIZE
    resp = _submit(client, prepared["tx"], signature)
    assert resp.status_code == 200, resp.get_json()
    data = resp.get_json()
    assert data["submitted"] is True
    assert len(bytes.fromhex(data["txhash"])) == 64
    tx = _prepared_tx(prepared)
    tx._data.signature = signature
    assert data["txhash"] == tx.generate_txhash(MAINNET_CHAIN_ID).hex()
    assert bytes(stub.pushed.transaction_hash).hex() == data["txhash"]


@pytest.mark.parametrize("mode", ["wrong", "empty"])
def test_submit_refuses_unexpected_node_txhash(mode):
    stub = FakeStub(push_txhash=mode)
    client = make_client(stub)
    prepared = _prepare(client).get_json()
    resp = _submit(client, prepared["tx"])
    assert resp.status_code == 502
    assert "txhash" in resp.get_json()["error"]


def test_chain_config_external_asset_not_inline(client):
    # Regression (devnet e2e): the build-time browser pin was an inline
    # <script> in index.html, which the CSP (script-src 'self') blocks, so
    # a devnet build's window.QSC_WALLET_CHAIN_ID never executed and the
    # wallet silently fell back to the mainnet pin. It must be an external
    # asset, served no-store so a network switch is not served stale.
    resp = client.get("/assets/chain_config.js")
    assert resp.status_code == 200
    assert b"window.QSC_WALLET_CHAIN_ID" in resp.data
    assert "no-store" in resp.headers.get("Cache-Control", "") or \
        "max-age=0" in resp.headers.get("Cache-Control", "")
    index = client.get("/")
    assert b'assets/chain_config.js' in index.data
    assert b'window.QSC_WALLET_CHAIN_ID = ' not in index.data
    csp = index.headers.get("Content-Security-Policy", "")
    assert "script-src 'self'" in csp
    assert "'unsafe-inline'" not in csp.split("style-src")[0]
