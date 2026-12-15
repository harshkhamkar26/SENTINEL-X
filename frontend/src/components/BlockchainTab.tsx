import { useState } from "react";
import { MerkleAnchorItem, MerkleInclusionProof, sentinelApi } from "../api";

interface BlockchainTabProps {
  token: string;
  anchors: MerkleAnchorItem[];
  auditValid: { valid: boolean; checked_records: number; latest_hash?: string } | null;
  onRefresh: () => Promise<void>;
  onError: (msg: string) => void;
}

export function BlockchainTab({
  token,
  anchors,
  auditValid,
  onRefresh,
  onError,
}: BlockchainTabProps) {
  const [seqInput, setSeqInput] = useState<string>("1");
  const [proof, setProof] = useState<MerkleInclusionProof | null>(null);

  return (
    <div style={{ display: "grid", gap: 16 }}>
      <div className="card">
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
          <div>
            <h3>Tamper-Evident Audit Chain & Merkle Blockchain Anchors</h3>
            <p className="muted">
              Operational audit entries are SHA-256 hash-chained locally and anchored in 32-byte
              Merkle roots (HMAC, hash-linked block ledger, or EVM smart contract).
            </p>
          </div>
          <button
            className="primary"
            onClick={async () => {
              try {
                onError("");
                await sentinelApi.createMerkleAnchor(token);
                await onRefresh();
              } catch (err) {
                onError(err instanceof Error ? err.message : "Anchor creation failed");
              }
            }}
          >
            Anchor New Audit Batch
          </button>
        </div>
        <p className="muted">
          Chain integrity:{" "}
          <span className={`badge ${auditValid?.valid ? "badge-ok" : "badge-danger"}`}>
            {auditValid?.valid ? "VALID" : "COMPROMISED"}
          </span>{" "}
          | Records: {auditValid?.checked_records ?? 0}
        </p>

        <table>
          <thead>
            <tr>
              <th>Range (seq)</th>
              <th>Records</th>
              <th>Backend</th>
              <th>Merkle Root</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {anchors.map((a) => (
              <tr key={a.anchor_id}>
                <td>
                  {a.from_seq}..{a.to_seq}
                </td>
                <td>{a.record_count}</td>
                <td>
                  <span className="badge badge-info">{a.anchor_backend}</span>
                </td>
                <td className="muted">{a.merkle_root.slice(0, 28)}...</td>
                <td>
                  <button
                    onClick={async () => {
                      const res = await sentinelApi.verifyMerkleAnchor(token, a.anchor_id);
                      if (!res.verified) {
                        onError(`Anchor ${a.anchor_id} verification failed!`);
                      } else {
                        await onRefresh();
                      }
                    }}
                  >
                    Verify Root
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card">
        <h3>Merkle Inclusion Proof Verifier</h3>
        <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 12 }}>
          <input
            type="number"
            min={1}
            value={seqInput}
            onChange={(e) => setSeqInput(e.target.value)}
            placeholder="Audit seq #"
          />
          <button
            onClick={async () => {
              try {
                onError("");
                const res = await sentinelApi.getMerkleProof(token, Number(seqInput));
                setProof(res);
              } catch (err) {
                onError(err instanceof Error ? err.message : "Proof lookup failed");
              }
            }}
          >
            Generate & Verify Inclusion Proof
          </button>
        </div>
        {proof && (
          <div className="list-item">
            <div>
              <strong>
                Seq #{proof.seq} ({proof.anchor_backend})
              </strong>{" "}
              <span className={`badge ${proof.verified ? "badge-ok" : "badge-danger"}`}>
                {proof.verified ? "PROOF VERIFIED" : "INVALID"}
              </span>
            </div>
            <div className="muted">Entry Hash: {proof.entry_hash}</div>
            <div className="muted">Merkle Root: {proof.merkle_root}</div>
            <div className="muted">Sibling Steps: {proof.proof.length}</div>
          </div>
        )}
      </div>
    </div>
  );
}
