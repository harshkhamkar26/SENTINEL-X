"""Unit and API tests for Merkle inclusion proofs, file ledger, and EVM RPC anchoring."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from sentinelx.audit.merkle import (
    EVMJsonRpcAnchorBackend,
    FileLedgerAnchorBackend,
    compute_merkle_root,
    generate_merkle_proof,
    verify_merkle_proof,
)


def _h(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def test_merkle_inclusion_proof_verifies_and_rejects_tampered_leaf() -> None:
    leaves = [_h(f"entry-{i}") for i in range(5)]  # odd leaf count tests duplication
    root = compute_merkle_root(leaves)

    for idx, leaf in enumerate(leaves):
        proof = generate_merkle_proof(leaves, idx)
        assert verify_merkle_proof(leaf_hash=leaf, proof=proof, expected_root=root) is True
        assert (
            verify_merkle_proof(leaf_hash=_h("tampered"), proof=proof, expected_root=root) is False
        )


def test_file_ledger_backend_chains_and_verifies_blocks(tmp_path: Path) -> None:
    ledger = tmp_path / "witness.jsonl"
    backend = FileLedgerAnchorBackend(ledger)

    r1 = backend.anchor_root(
        merkle_root=_h("r1"),
        chain_tip_hash=_h("tip1"),
        from_seq=1,
        to_seq=5,
    )
    r2 = backend.anchor_root(
        merkle_root=_h("r2"),
        chain_tip_hash=_h("tip2"),
        from_seq=6,
        to_seq=10,
    )
    assert r1["block_index"] == 1
    assert r1["prev_block_hash"] == "0" * 64
    assert r2["block_index"] == 2
    assert r2["prev_block_hash"] == r1["block_hash"]
    assert backend.verify_ledger()["valid"] is True
    assert backend.verify_ledger()["blocks_checked"] == 2

    # Tampering block 1 breaks ledger verification
    lines = ledger.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[0])
    tampered["merkle_root"] = _h("forged")
    lines[0] = json.dumps(tampered)
    ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert backend.verify_ledger()["valid"] is False
    assert backend.verify_ledger()["broken_block"] == 1


def test_evm_json_rpc_backend_encodes_calldata_and_handles_mock_rpc() -> None:
    with pytest.raises(ValueError, match="must be configured"):
        EVMJsonRpcAnchorBackend(rpc_url="", contract_address="")

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode())
        method = body["method"]
        if method == "eth_chainId":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "0xaa36a7"})
        if method == "eth_blockNumber":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "0x100"})
        if method == "eth_sendTransaction":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "0xtxhash123"})
        return httpx.Response(404)

    backend = EVMJsonRpcAnchorBackend(
        rpc_url="https://sepolia.example.invalid",
        contract_address="0x1111111111111111111111111111111111111111",
        chain_id=11155111,
        transport=httpx.MockTransport(handler),
    )
    receipt = backend.anchor_root(
        merkle_root=_h("root"),
        chain_tip_hash=_h("tip"),
        from_seq=1,
        to_seq=4,
    )
    assert receipt["chain_id"] == 11155111
    assert receipt["tx_hash"] == "0xtxhash123"
    assert receipt["calldata"].startswith("0x9b6b7a4f")

    # Wrong chain ID fails closed
    wrong_chain = EVMJsonRpcAnchorBackend(
        rpc_url="https://sepolia.example.invalid",
        contract_address="0x1111111111111111111111111111111111111111",
        chain_id=1,
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(RuntimeError, match="Chain ID mismatch"):
        wrong_chain.anchor_root(
            merkle_root=_h("root"),
            chain_tip_hash=_h("tip"),
            from_seq=1,
            to_seq=4,
        )


def test_api_merkle_anchor_list_and_inclusion_proof(
    client: TestClient,
    admin_headers: dict[str, str],
    analyst_headers: dict[str, str],
) -> None:
    # Generate some audit records via ingestion
    client.post(
        "/api/v1/events/ingest",
        headers=analyst_headers,
        json={
            "timestamp": "2026-12-15T12:00:00Z",
            "source": "fw-1",
            "source_type": "syslog",
            "event_type": "network_flow",
        },
    )

    anchor = client.post("/api/v1/audit/merkle/anchor", headers=admin_headers)
    assert anchor.status_code == 200
    anchor_data = anchor.json()
    assert anchor_data["verified"] is True

    anchors = client.get("/api/v1/audit/merkle/anchors", headers=analyst_headers)
    assert anchors.status_code == 200
    assert len(anchors.json()) == 1

    proof_resp = client.get("/api/v1/audit/merkle/proof/1", headers=analyst_headers)
    assert proof_resp.status_code == 200
    proof_data = proof_resp.json()
    assert proof_data["seq"] == 1
    assert proof_data["merkle_root"] == anchor_data["merkle_root"]
    assert proof_data["verified"] is True
