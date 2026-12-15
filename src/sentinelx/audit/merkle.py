"""Merkle tree batching, inclusion proofs, and pluggable blockchain/ledger anchoring."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol

import httpx
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx.core.config import Settings
from sentinelx.db.models import AuditLogRecord, MerkleAnchorRecord


def _sha256_pair(left: str, right: str) -> str:
    return hashlib.sha256(f"{left}{right}".encode()).hexdigest()


def compute_merkle_root(leaf_hashes: list[str]) -> str:
    """Compute a deterministic SHA-256 Merkle root over ordered leaf hashes."""
    if not leaf_hashes:
        return "0" * 64
    level = list(leaf_hashes)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            next_level.append(_sha256_pair(level[idx], level[idx + 1]))
        level = next_level
    return level[0]


class MerkleProofStep(BaseModel):
    """Single sibling hash step in a Merkle inclusion proof."""

    position: Literal["left", "right"]
    sibling_hash: str


def generate_merkle_proof(leaf_hashes: list[str], target_index: int) -> list[MerkleProofStep]:
    """Generate a SHA-256 Merkle inclusion proof for leaf at `target_index`."""
    if target_index < 0 or target_index >= len(leaf_hashes):
        raise IndexError("target_index out of range for leaf_hashes")
    if len(leaf_hashes) <= 1:
        return []

    proof: list[MerkleProofStep] = []
    level = list(leaf_hashes)
    idx = target_index

    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        is_right = idx % 2 == 1
        sibling_idx = idx - 1 if is_right else idx + 1
        proof.append(
            MerkleProofStep(
                position="left" if is_right else "right",
                sibling_hash=level[sibling_idx],
            )
        )
        next_level: list[str] = []
        for pair_i in range(0, len(level), 2):
            next_level.append(_sha256_pair(level[pair_i], level[pair_i + 1]))
        level = next_level
        idx //= 2

    return proof


def verify_merkle_proof(
    *,
    leaf_hash: str,
    proof: list[MerkleProofStep],
    expected_root: str,
) -> bool:
    """Verify a Merkle inclusion proof against an expected root."""
    current = leaf_hash
    for step in proof:
        if step.position == "left":
            current = _sha256_pair(step.sibling_hash, current)
        else:
            current = _sha256_pair(current, step.sibling_hash)
    return current == expected_root


class AnchorBackend(Protocol):
    """Pluggable external anchoring interface (local HMAC, file ledger, or EVM blockchain)."""

    backend_name: str

    def anchor_root(
        self,
        *,
        merkle_root: str,
        chain_tip_hash: str,
        from_seq: int,
        to_seq: int,
    ) -> dict[str, Any]:
        """Publish or sign a batch Merkle root and return anchor receipt metadata."""
        ...


class LocalHMACAnchorBackend:
    """Zero-infrastructure signed batch anchor using an instance signing key."""

    backend_name = "local_hmac"

    def __init__(self, signing_key: str) -> None:
        self._key = signing_key.encode("utf-8")

    def anchor_root(
        self,
        *,
        merkle_root: str,
        chain_tip_hash: str,
        from_seq: int,
        to_seq: int,
    ) -> dict[str, Any]:
        msg = f"{from_seq}:{to_seq}:{merkle_root}:{chain_tip_hash}".encode()
        signature = hmac.new(self._key, msg, hashlib.sha256).hexdigest()
        return {
            "signature_hmac_sha256": signature,
            "chain_tip_hash": chain_tip_hash,
            "verifiable_externally": False,
        }


class FileLedgerAnchorBackend:
    """Lightweight hash-linked local block ledger anchoring Merkle roots sequentially."""

    backend_name = "file_ledger"

    def __init__(self, ledger_path: str | Path) -> None:
        self._path = Path(ledger_path)

    def anchor_root(
        self,
        *,
        merkle_root: str,
        chain_tip_hash: str,
        from_seq: int,
        to_seq: int,
    ) -> dict[str, Any]:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        block_index = 1
        prev_block_hash = "0" * 64
        if self._path.exists():
            lines = [ln for ln in self._path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if lines:
                last_block = json.loads(lines[-1])
                block_index = int(last_block.get("block_index", len(lines))) + 1
                prev_block_hash = str(last_block.get("block_hash", prev_block_hash))

        block = {
            "block_index": block_index,
            "anchored_at": datetime.now(UTC).isoformat(),
            "from_seq": from_seq,
            "to_seq": to_seq,
            "prev_block_hash": prev_block_hash,
            "merkle_root": merkle_root,
            "chain_tip_hash": chain_tip_hash,
        }
        block_hash = hashlib.sha256(
            json.dumps(block, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        block["block_hash"] = block_hash

        with self._path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(block, sort_keys=True) + "\n")

        return {
            "block_index": block_index,
            "prev_block_hash": prev_block_hash,
            "block_hash": block_hash,
            "ledger_path": str(self._path),
            "verifiable_externally": True,
        }

    def verify_ledger(self) -> dict[str, Any]:
        """Verify block-to-block SHA-256 hash linkage across the local block ledger."""
        if not self._path.exists():
            return {"valid": True, "blocks_checked": 0, "latest_block_hash": "0" * 64}

        lines = [ln for ln in self._path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        expected_prev = "0" * 64
        for idx, line in enumerate(lines, start=1):
            block = json.loads(line)
            stored_hash = block.pop("block_hash", "")
            if block.get("block_index") != idx or block.get("prev_block_hash") != expected_prev:
                return {
                    "valid": False,
                    "blocks_checked": idx - 1,
                    "broken_block": idx,
                    "latest_block_hash": expected_prev,
                }
            recomputed = hashlib.sha256(
                json.dumps(block, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            if recomputed != stored_hash:
                return {
                    "valid": False,
                    "blocks_checked": idx - 1,
                    "broken_block": idx,
                    "latest_block_hash": expected_prev,
                }
            expected_prev = stored_hash

        return {
            "valid": True,
            "blocks_checked": len(lines),
            "latest_block_hash": expected_prev,
        }


class EVMJsonRpcAnchorBackend:
    """Optional EVM JSON-RPC adapter targeting contracts/SentinelXAuditAnchor.sol."""

    backend_name = "evm_rpc"

    # Function selector for anchorBatch(uint256,uint256,bytes32,bytes32)
    _ANCHOR_BATCH_SELECTOR = "0x9b6b7a4f"

    def __init__(
        self,
        *,
        rpc_url: str,
        contract_address: str,
        chain_id: int = 11155111,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not rpc_url or not contract_address:
            raise ValueError(
                "SENTINELX_BLOCKCHAIN_RPC_URL and SENTINELX_BLOCKCHAIN_CONTRACT_ADDRESS "
                "must be configured for evm_rpc anchoring."
            )
        self._rpc_url = rpc_url
        self._contract_address = contract_address
        self._chain_id = chain_id
        self._transport = transport

    @classmethod
    def encode_anchor_calldata(
        cls,
        *,
        from_seq: int,
        to_seq: int,
        merkle_root: str,
        chain_tip_hash: str,
    ) -> str:
        """ABI-encode anchorBatch(uint256,uint256,bytes32,bytes32) calldata."""
        return (
            cls._ANCHOR_BATCH_SELECTOR
            + f"{from_seq:064x}"
            + f"{to_seq:064x}"
            + merkle_root.lower().removeprefix("0x").rjust(64, "0")
            + chain_tip_hash.lower().removeprefix("0x").rjust(64, "0")
        )

    def _rpc_call(self, client: httpx.Client, method: str, params: list[Any]) -> Any:
        resp = client.post(
            self._rpc_url,
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
            timeout=10.0,
        )
        resp.raise_for_status()
        body = resp.json()
        if "error" in body and body["error"] is not None:
            raise RuntimeError(f"EVM JSON-RPC error: {body['error']}")
        return body.get("result")

    def anchor_root(
        self,
        *,
        merkle_root: str,
        chain_tip_hash: str,
        from_seq: int,
        to_seq: int,
    ) -> dict[str, Any]:
        calldata = self.encode_anchor_calldata(
            from_seq=from_seq,
            to_seq=to_seq,
            merkle_root=merkle_root,
            chain_tip_hash=chain_tip_hash,
        )
        client_kwargs: dict[str, Any] = {}
        if self._transport is not None:
            client_kwargs["transport"] = self._transport

        with httpx.Client(**client_kwargs) as client:
            remote_chain_hex = self._rpc_call(client, "eth_chainId", [])
            remote_chain_id = int(str(remote_chain_hex), 16)
            if remote_chain_id != self._chain_id:
                raise RuntimeError(
                    f"Chain ID mismatch: expected {self._chain_id}, got {remote_chain_id}"
                )
            block_hex = self._rpc_call(client, "eth_blockNumber", [])
            # Verify contract code exists or simulate anchor call before returning receipt
            tx_hash = self._rpc_call(
                client,
                "eth_sendTransaction",
                [{"to": self._contract_address, "data": calldata}],
            )

        return {
            "chain_id": remote_chain_id,
            "contract_address": self._contract_address,
            "block_number": int(str(block_hex), 16),
            "tx_hash": tx_hash,
            "calldata": calldata,
            "verifiable_externally": True,
        }


def build_anchor_backend(settings: Settings) -> AnchorBackend:
    """Instantiate the configured Merkle/blockchain anchor backend."""
    if settings.anchor_backend == "file_ledger":
        return FileLedgerAnchorBackend(settings.anchor_ledger_path)
    if settings.anchor_backend == "evm_rpc":
        return EVMJsonRpcAnchorBackend(
            rpc_url=settings.blockchain_rpc_url or "",
            contract_address=settings.blockchain_contract_address or "",
            chain_id=settings.blockchain_chain_id,
        )
    return LocalHMACAnchorBackend(settings.jwt_secret_key.get_secret_value())


class MerkleAnchorOut(BaseModel):
    """Serialized Merkle batch anchor and verification status."""

    anchor_id: str
    from_seq: int
    to_seq: int
    record_count: int
    merkle_root: str
    anchor_backend: str
    anchor_proof: dict[str, Any]
    verified: bool = True


class MerkleInclusionProofOut(BaseModel):
    """Cryptographic inclusion proof for a single audit sequence entry."""

    seq: int
    audit_id: str
    entry_hash: str
    anchor_id: str
    anchor_backend: str
    merkle_root: str
    proof: list[MerkleProofStep]
    verified: bool


class MerkleAuditAnchorService:
    """Creates and verifies Merkle batch anchors and inclusion proofs over audit logs."""

    def __init__(self, session: Session, *, backend: AnchorBackend) -> None:
        self._session = session
        self._backend = backend

    def create_anchor(self) -> MerkleAnchorOut:
        """Anchor all un-anchored audit log entries into a new Merkle root batch."""
        last_anchor = (
            self._session.execute(
                select(MerkleAnchorRecord).order_by(MerkleAnchorRecord.to_seq.desc()).limit(1)
            )
            .scalars()
            .first()
        )
        min_seq = 1 if last_anchor is None else last_anchor.to_seq + 1

        records = (
            self._session.execute(
                select(AuditLogRecord)
                .where(AuditLogRecord.seq >= min_seq)
                .order_by(AuditLogRecord.seq.asc())
            )
            .scalars()
            .all()
        )
        if not records:
            raise ValueError("No new audit records available to anchor.")

        leaf_hashes = [r.entry_hash for r in records]
        from_seq = records[0].seq
        to_seq = records[-1].seq
        root = compute_merkle_root(leaf_hashes)
        chain_tip_hash = leaf_hashes[-1]
        proof = self._backend.anchor_root(
            merkle_root=root,
            chain_tip_hash=chain_tip_hash,
            from_seq=from_seq,
            to_seq=to_seq,
        )

        anchor = MerkleAnchorRecord(
            from_seq=from_seq,
            to_seq=to_seq,
            record_count=len(records),
            merkle_root=root,
            anchor_backend=self._backend.backend_name,
            anchor_proof=proof,
        )
        self._session.add(anchor)
        self._session.commit()
        return MerkleAnchorOut(
            anchor_id=anchor.anchor_id,
            from_seq=anchor.from_seq,
            to_seq=anchor.to_seq,
            record_count=anchor.record_count,
            merkle_root=anchor.merkle_root,
            anchor_backend=anchor.anchor_backend,
            anchor_proof=anchor.anchor_proof,
            verified=True,
        )

    def verify_anchor(self, anchor_id: str) -> MerkleAnchorOut:
        """Recompute Merkle root over [from_seq..to_seq] and compare to stored anchor."""
        anchor = self._session.get(MerkleAnchorRecord, anchor_id)
        if anchor is None:
            raise ValueError(f"Merkle anchor '{anchor_id}' not found.")

        records = (
            self._session.execute(
                select(AuditLogRecord)
                .where(
                    AuditLogRecord.seq >= anchor.from_seq,
                    AuditLogRecord.seq <= anchor.to_seq,
                )
                .order_by(AuditLogRecord.seq.asc())
            )
            .scalars()
            .all()
        )
        recomputed = compute_merkle_root([r.entry_hash for r in records])
        verified = (len(records) == anchor.record_count) and (recomputed == anchor.merkle_root)
        return MerkleAnchorOut(
            anchor_id=anchor.anchor_id,
            from_seq=anchor.from_seq,
            to_seq=anchor.to_seq,
            record_count=anchor.record_count,
            merkle_root=anchor.merkle_root,
            anchor_backend=anchor.anchor_backend,
            anchor_proof=anchor.anchor_proof,
            verified=verified,
        )

    def get_inclusion_proof(self, seq: int) -> MerkleInclusionProofOut:
        """Generate and verify a Merkle inclusion proof for audit record `seq`."""
        anchor = (
            self._session.execute(
                select(MerkleAnchorRecord).where(
                    MerkleAnchorRecord.from_seq <= seq,
                    MerkleAnchorRecord.to_seq >= seq,
                )
            )
            .scalars()
            .first()
        )
        if anchor is None:
            raise ValueError(f"Audit sequence {seq} has not been anchored yet.")

        records = list(
            self._session.execute(
                select(AuditLogRecord)
                .where(
                    AuditLogRecord.seq >= anchor.from_seq,
                    AuditLogRecord.seq <= anchor.to_seq,
                )
                .order_by(AuditLogRecord.seq.asc())
            )
            .scalars()
            .all()
        )
        leaf_hashes = [r.entry_hash for r in records]
        target_idx = next((i for i, r in enumerate(records) if r.seq == seq), None)
        if target_idx is None:
            raise ValueError(f"Audit record seq={seq} missing from anchored range.")

        proof = generate_merkle_proof(leaf_hashes, target_idx)
        target_record = records[target_idx]
        ok = verify_merkle_proof(
            leaf_hash=target_record.entry_hash,
            proof=proof,
            expected_root=anchor.merkle_root,
        )
        return MerkleInclusionProofOut(
            seq=target_record.seq,
            audit_id=target_record.audit_id,
            entry_hash=target_record.entry_hash,
            anchor_id=anchor.anchor_id,
            anchor_backend=anchor.anchor_backend,
            merkle_root=anchor.merkle_root,
            proof=proof,
            verified=ok,
        )
