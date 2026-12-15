// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title SentinelXAuditAnchor
 * @notice Minimal immutable registry anchoring 32-byte SHA-256 Merkle roots
 *         of SENTINEL-X audit log batches. No sensitive telemetry is stored on-chain.
 */
contract SentinelXAuditAnchor {
    struct AnchoredBatch {
        uint256 fromSeq;
        uint256 toSeq;
        bytes32 merkleRoot;
        bytes32 chainTipHash;
        uint256 anchoredAt;
        address publisher;
    }

    address public immutable owner;
    uint256 public batchCount;
    mapping(uint256 => AnchoredBatch) public batches;

    event BatchAnchored(
        uint256 indexed batchId,
        uint256 indexed fromSeq,
        uint256 indexed toSeq,
        bytes32 merkleRoot,
        bytes32 chainTipHash,
        address publisher
    );

    error Unauthorized();
    error InvalidSequenceRange();

    constructor() {
        owner = msg.sender;
    }

    function anchorBatch(
        uint256 fromSeq,
        uint256 toSeq,
        bytes32 merkleRoot,
        bytes32 chainTipHash
    ) external returns (uint256 batchId) {
        if (msg.sender != owner) revert Unauthorized();
        if (fromSeq == 0 || toSeq < fromSeq) revert InvalidSequenceRange();

        batchId = ++batchCount;
        batches[batchId] = AnchoredBatch({
            fromSeq: fromSeq,
            toSeq: toSeq,
            merkleRoot: merkleRoot,
            chainTipHash: chainTipHash,
            anchoredAt: block.timestamp,
            publisher: msg.sender
        });

        emit BatchAnchored(
            batchId,
            fromSeq,
            toSeq,
            merkleRoot,
            chainTipHash,
            msg.sender
        );
    }

    function verifyRoot(uint256 batchId, bytes32 candidateRoot) external view returns (bool) {
        return batches[batchId].merkleRoot == candidateRoot && candidateRoot != bytes32(0);
    }
}
