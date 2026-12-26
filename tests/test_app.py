"""Relay tests. Need the QSC node package importable (same requirement as
running the relay); skipped when it is not installed.

Run: PYTHONPATH=src:../QSC_node/src python -m pytest tests/test_app.py
"""
import base64

import pytest

pytest.importorskip("qsc.generated.qsc_pb2")
pytest.importorskip("flask")

from qsc.core.txs.TransferTransaction import TransferTransaction  # noqa: E402
from qsc.crypto import bip39  # noqa: E402
from qsc.crypto.bip39_derivation import derive_keypair  # noqa: E402
from qsc.generated import qsc_pb2  # noqa: E402

from qsc_wallet_web.app import _parse_amount, create_app  # noqa: E402

PHRASE = bip39.entropy_to_mnemonic(bytes(32))
KEY = derive_keypair(PHRASE, "ml_dsa_44", 0, "")
TO = bytes(range(64))


class FakeStub:
    """Node stub that builds the requested transfer like TransferCoins."""

    def __init__(self, substitute=False):
        self.substitute = substitute
        self.pushed = None

    def GetNodeState(self, req, timeout=None):
        info = qsc_pb2.NodeInfo(block_height=20000, base_fee=1)
        info.state = qsc_pb2.NodeInfo.SYNCED
        return qsc_pb2.GetNodeStateResp(info=info)

    def TransferCoins(self, req, timeout=None):
        to = bytes([9]) * 64 if self.substitute else bytes(req.addresses_to[0])
        tx = TransferTransaction.create(
            [to], [int(req.amounts[0])], b"", int(req.fee), bytes(req.xmss_pk))
        resp = qsc_pb2.TransferCoinsResp()
        resp.extended_transaction_unsigned.tx.CopyFrom(tx.pbdata)
        return resp

    def GetAddressState(self, req, timeout=None):
        resp = qsc_pb2.GetAddressStateResp()
        resp.state.balance = 10 ** 15
        resp.state.nonce = 6
        return resp

    def GetOptimizedAddressState(self, req, timeout=None):
        resp = qsc_pb2.GetAddressStateResp()
        resp.state.balance = 10 ** 15
        resp.state.nonce = 6
        return resp

    def GetTransactionsByAddress(self, req, timeout=None):
        return qsc_pb2.GetTransactionsByAddressResp()

    def PushTransaction(self, req, timeout=None):
        self.pushed = req.transaction_signed
        resp = qsc_pb2.PushTransactionResp()
        resp.error_code = qsc_pb2.PushTransactionResp.SUBMITTED
        resp.tx_hash = bytes(req.transaction_signed.transaction_hash)
        return resp


@pytest.fixture()
def client():
    app = create_app(FakeStub())
    app.config["TESTING"] = True
    return app.test_client()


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


def test_prepare_returns_chain_id_and_string_amounts(client):
    resp = _prepare(client)
    assert resp.status_code == 200, resp.get_json()
    data = resp.get_json()
    assert len(bytes.fromhex(data["chain_id"])) >= 64
    assert data["nonce"] == "7"
    assert data["fee"] == "5000"
    assert isinstance(data["balance"], str)
    tx = TransferTransaction.from_pbdata(
        qsc_pb2.Transaction.FromString(base64.b64decode(data["tx"])))
    assert [int(a) for a in tx.amounts] == [9007199254740993]
    assert tx.version == 2
    assert tx.signature_scheme == 3


def test_prepare_rejects_float_amount(client):
    resp = _prepare(client, amount=1.5)
    assert resp.status_code == 400


def test_prepare_refuses_substituted_node_tx():
    app = create_app(FakeStub(substitute=True))
    resp = _prepare(app.test_client())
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
    assert resp.get_json()["account"]["balance"] == str(10 ** 15)
    assert client.get("/api/overview").status_code in (404, 405)


def test_rate_limit(client):
    for _ in range(20):
        assert _prepare(client).status_code == 200
    assert _prepare(client).status_code == 429
