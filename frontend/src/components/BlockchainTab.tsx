import { useState } from "react";
import {
  AuditRecordItem,
  MerkleAnchorItem,
  MerkleInclusionProof,
  sentinelApi,
} from "../api";

interface BlockchainTabProps {
  token: string;
  anchors: MerkleAnchorItem[];
  recentAudit: AuditRecordItem[];
  auditValid: { valid: boolean; checked_records: number; latest_hash?: string } | null;
  onRefresh: () => Promise<void>;
  onError: (msg: string) => void;
}

export function BlockchainTab({
  token,
  anchors,
  recentAudit,
  auditValid,
  onRefresh,
  onError,
}: BlockchainTabProps) {
  const [seqInput, setSeqInput] = useState<string>("1");
  const [proof, setProof] = useState<MerkleInclusionProof | null>(null);
  const [verifyMsg, setVerifyMsg] = useState<string>("");

  return (
    <div style={{ display: "grid", gap: 16 }}>
      <div className="explain-box">
        <strong>Lightweight Blockchain &amp; Tamper-Evident Audit:</strong> Instead of slowing down
        ingestion by putting raw logs on-chain, every audit record is chained via{" "}
        <span className="mono">SHA-256(seq | prev_hash | payload_hash)</span>. Batches are sealed
        into <strong>32-byte Merkle Roots</strong> anchored to our hash-linked block ledger (or an
        EVM smart contract via <span className="mono">SentinelXAuditAnchor.sol</span>).
      </div>

      {/* Merkle Anchoring Controls */}
      <div className="card">
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 10 }}>
          <div>
            <h3>Audit Chain &amp; Merkle Block Anchors</h3>
            <p className="muted" style={{ margin: 0 }}>
              Chain status:{" "}
              <span className={`badge ${auditValid?.valid ? "badge-ok" : "badge-danger"}`}>
                {auditValid?.valid ? "CRYPTOGRAPHICALLY VALID" : "TAMPERING DETECTED"}
              </span>{" "}
              | Checked entries: {auditValid?.checked_records ?? 0}
            </p>
          </div>
          <button
            className="primary"
            onClick={async () => {
              try {
                onError("");
                setVerifyMsg("");
                await sentinelApi.createMerkleAnchor(token);
                await onRefresh();
              } catch (err) {
                onError(err instanceof Error ? err.message : "No new un-anchored audit records");
              }
            }}
          >
            Anchor New Merkle Block
          </button>
        </div>

        {verifyMsg && <div className="success-banner" style={{ marginTop: 12 }}>{verifyMsg}</div>}

        <table style={{ marginTop: 12 }}>
          <thead>
            <tr>
              <th>Audit Seq Range</th>
              <th>Records</th>
              <th>Backend</th>
              <th>32-Byte Merkle Root</th>
              <th>Block Proof / Action</th>
            </tr>
          </thead>
          <tbody>
            {anchors.length === 0 ? (
              <tr>
                <td colSpan={5} className="muted">
                  No Merkle blocks anchored yet. Click <strong>Anchor New Merkle Block</strong>.
                </td>
              </tr>
            ) : (
              anchors.map((a) => (
                <tr key={a.anchor_id}>
                  <td>
                    #{a.from_seq} .. #{a.to_seq}
                  </td>
                  <td>{a.record_count}</td>
                  <td>
                    <span className="badge badge-info">{a.anchor_backend}</span>
                  </td>
                  <td className="mono">{a.merkle_root.slice(0, 26)}…</td>
                  <td>
                    <button
                      className="sm"
                      onClick={async () => {
                        const res = await sentinelApi.verifyMerkleAnchor(token, a.anchor_id);
                        setVerifyMsg(
                          res.verified
                            ? `Anchor ${a.from_seq}..${a.to_seq} verified against all audit records.`
                            : `Anchor ${a.anchor_id} failed verification!`
                        );
                      }}
                    >
                      Verify Root
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Inclusion Proof + Linked Audit Blocks */}
      <div className="grid-2">
        <div className="card">
          <h3>Merkle Inclusion Proof Verifier</h3>
          <p className="muted">
            Prove any single audit log sequence existed inside an anchored block without exposing
            other logs.
          </p>
          <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 12 }}>
            <input
              type="number"
              min={1}
              value={seqInput}
              onChange={(e) => setSeqInput(e.target.value)}
              placeholder="Audit seq #"
              style={{ width: 120 }}
            />
            <button
              className="primary"
              onClick={async () => {
                try {
                  onError("");
                  setProof(await sentinelApi.getMerkleProof(token, Number(seqInput)));
                } catch (err) {
                  onError(
                    err instanceof Error
                      ? err.message
                      : "Anchor a batch covering this seq first"
                  );
                }
              }}
            >
              Verify Seq Proof
            </button>
          </div>
          {proof && (
            <div className="list-item">
              <div style={{ display: "flex", justifyContent: "space-between" }}>
                <strong>
                  Seq #{proof.seq} ({proof.anchor_backend})
                </strong>
                <span className={`badge ${proof.verified ? "badge-ok" : "badge-danger"}`}>
                  {proof.verified ? "PROOF VERIFIED" : "INVALID"}
                </span>
              </div>
              <div className="mono muted" style={{ marginTop: 6 }}>
                Leaf Hash: {proof.entry_hash}
              </div>
              <div className="mono muted">Merkle Root: {proof.merkle_root}</div>
              <div className="muted" style={{ marginTop: 6 }}>
                Cryptographic Path ({proof.proof.length} sibling hashes):
              </div>
              {proof.proof.map((step, i) => (
                <div key={i} className="mono muted">
                  [{i + 1}] {step.position}: {step.sibling_hash.slice(0, 28)}…
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="card" style={{ maxHeight: 420, overflowY: "auto" }}>
          <h3>Recent Hash-Chained Audit Entries</h3>
          {recentAudit.map((r) => (
            <div key={r.audit_id} className="list-item">
              <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                <strong>
                  #{r.seq} — {r.action}
                </strong>
                <span className="badge badge-info">{r.outcome}</span>
              </div>
              <div className="muted">
                actor={r.actor} ({r.actor_role}) | {r.resource_type}
              </div>
              <div className="mono muted" style={{ marginTop: 4 }}>
                prev: {r.prev_hash.slice(0, 14)}… -&gt; hash: {r.entry_hash.slice(0, 14)}…
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
