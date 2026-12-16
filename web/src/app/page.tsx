"use client";

import React, { useState } from "react";
import { ShieldCheck, Search, FileKey2, Activity, Lock, Terminal } from "lucide-react";

interface TenantUsage {
  tenant_id: string;
  rewrapped_objects: number;
  header_bytes_written: number;
  indexed_documents: number;
  search_queries: number;
}

interface CbomRecord {
  tenant_id: string;
  object_key: string;
  pre_algorithm: string;
  post_algorithm: string;
  payload_binding_digest_hex: string;
  header_bytes_written: number;
  timestamp_unix: number;
  mldsa65_signature_hex?: string;
}

export default function DashboardPage() {
  const [tenantId, setTenantId] = useState("acme-corp");
  const [provisionStatus, setProvisionStatus] = useState<string>("");
  const [usage, setUsage] = useState<TenantUsage | null>(null);
  const [cbom, setCbom] = useState<CbomRecord[]>([]);

  // Rewrap state
  const [objectKey, setObjectKey] = useState("s3://acme-archive/2026/contract.pdf");
  const [payloadSize, setPayloadSize] = useState("104857600");
  const [rewrapMsg, setRewrapMsg] = useState("");

  // Blind Index state
  const [docKey, setDocKey] = useState("s3://acme-archive/2026/contract.pdf");
  const [docText, setDocText] = useState("invoice 2026 confidential approved");
  const [searchQuery, setSearchQuery] = useState("invoice AND 2026 NOT draft");
  const [searchHits, setSearchHits] = useState<string[]>([]);

  async function refreshTenantData(tid: string) {
    const [uRes, cRes] = await Promise.all([
      fetch(`/api/pqwrap/v1/tenants/${encodeURIComponent(tid)}/usage`),
      fetch(`/api/pqwrap/v1/tenants/${encodeURIComponent(tid)}/cbom`),
    ]);
    if (uRes.ok) setUsage(await uRes.json());
    if (cRes.ok) setCbom(await cRes.json());
  }

  async function handleProvision() {
    setProvisionStatus("Provisioning...");
    const res = await fetch(`/api/pqwrap/v1/tenants/${encodeURIComponent(tenantId)}/provision`, {
      method: "POST",
    });
    if (res.ok) {
      const data = await res.json();
      setProvisionStatus(`Active (ns: ${data.namespace_hash_hex.slice(0, 12)}...)`);
      await refreshTenantData(tenantId);
    } else {
      setProvisionStatus(`Error: ${res.status}`);
    }
  }

  async function handleRewrap(e: React.FormEvent) {
    e.preventDefault();
    setRewrapMsg("Re-wrapping...");
    const digestHex = "aa".repeat(32);
    const res = await fetch(`/api/pqwrap/v1/tenants/${encodeURIComponent(tenantId)}/rewrap`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        object_key: objectKey,
        payload_size_bytes: Number(payloadSize) || 10485760,
        payload_digest_hex: digestHex,
      }),
    });
    if (res.ok) {
      const data = await res.json();
      setRewrapMsg(`Re-wrapped in PQENV1 (${data.header_bytes} B header, ML-DSA-65 signed)`);
      await refreshTenantData(tenantId);
    } else {
      setRewrapMsg(await res.text());
    }
  }

  async function handleIndex(e: React.FormEvent) {
    e.preventDefault();
    await fetch(`/api/pqwrap/v1/tenants/${encodeURIComponent(tenantId)}/index`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ object_key: docKey, text: docText }),
    });
    await refreshTenantData(tenantId);
  }

  async function handleSearch(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch(
      `/api/pqwrap/v1/tenants/${encodeURIComponent(tenantId)}/search?q=${encodeURIComponent(searchQuery)}`
    );
    if (res.ok) {
      const data = await res.json();
      setSearchHits(data.hits || []);
      await refreshTenantData(tenantId);
    }
  }

  const cardStyle: React.CSSProperties = {
    background: "#111827",
    border: "1px solid #1f2937",
    borderRadius: 12,
    padding: 20,
  };

  const inputStyle: React.CSSProperties = {
    width: "100%",
    padding: "10px 12px",
    borderRadius: 8,
    border: "1px solid #374151",
    background: "#0b1120",
    color: "#f8fafc",
    fontSize: 14,
  };

  const btnStyle: React.CSSProperties = {
    padding: "10px 16px",
    borderRadius: 8,
    border: "none",
    background: "#2563eb",
    color: "#ffffff",
    fontWeight: 600,
    cursor: "pointer",
    fontSize: 14,
  };

  return (
    <main style={{ maxWidth: 1120, margin: "0 auto", padding: "32px 20px" }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 28, flexWrap: "wrap", gap: 16 }}>
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <ShieldCheck size={28} color="#38bdf8" />
            <h1 style={{ margin: 0, fontSize: 24, fontWeight: 700 }}>PQWrap Control Plane</h1>
          </div>
          <p style={{ margin: "6px 0 0", color: "#94a3b8", fontSize: 14 }}>
            Zero-Knowledge Post-Quantum Envelope Re-Wrapper (X25519 + ML-KEM-768 + ML-DSA-65) & Blind-Index Search
          </p>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <input
            value={tenantId}
            onChange={(e) => setTenantId(e.target.value)}
            placeholder="tenant_id"
            style={{ ...inputStyle, width: 180 }}
          />
          <button onClick={handleProvision} style={btnStyle}>
            Connect / Provision
          </button>
          {provisionStatus && (
            <span style={{ fontSize: 12, color: "#34d399" }}>{provisionStatus}</span>
          )}
        </div>
      </header>

      {/* Usage Metering Cards */}
      <section style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 16, marginBottom: 24 }}>
        <div style={cardStyle}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, color: "#94a3b8", fontSize: 13 }}>
            <FileKey2 size={16} /> Re-Wrapped Objects
          </div>
          <div style={{ fontSize: 28, fontWeight: 700, marginTop: 8 }}>{usage?.rewrapped_objects ?? 0}</div>
        </div>
        <div style={cardStyle}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, color: "#94a3b8", fontSize: 13 }}>
            <Activity size={16} /> PQENV1 Header Bytes
          </div>
          <div style={{ fontSize: 28, fontWeight: 700, marginTop: 8 }}>{usage?.header_bytes_written ?? 0} B</div>
        </div>
        <div style={cardStyle}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, color: "#94a3b8", fontSize: 13 }}>
            <Lock size={16} /> Blind-Indexed Docs
          </div>
          <div style={{ fontSize: 28, fontWeight: 700, marginTop: 8 }}>{usage?.indexed_documents ?? 0}</div>
        </div>
        <div style={cardStyle}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, color: "#94a3b8", fontSize: 13 }}>
            <Search size={16} /> Blind Search Queries
          </div>
          <div style={{ fontSize: 28, fontWeight: 700, marginTop: 8 }}>{usage?.search_queries ?? 0}</div>
        </div>
      </section>

      {/* Operations Grid */}
      <section style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(340px, 1fr))", gap: 20, marginBottom: 24 }}>
        <form onSubmit={handleRewrap} style={{ ...cardStyle, display: "flex", flexDirection: "column", gap: 12 }}>
          <h2 style={{ margin: 0, fontSize: 16 }}>In-Place PQC Envelope Re-Wrap</h2>
          <input value={objectKey} onChange={(e) => setObjectKey(e.target.value)} placeholder="S3 Object Key" style={inputStyle} />
          <input value={payloadSize} onChange={(e) => setPayloadSize(e.target.value)} placeholder="Payload Size (bytes)" style={inputStyle} />
          <button type="submit" style={btnStyle}>Upgrade Envelope to PQENV1</button>
          {rewrapMsg && <div style={{ fontSize: 13, color: "#38bdf8" }}>{rewrapMsg}</div>}
        </form>

        <div style={{ ...cardStyle, display: "flex", flexDirection: "column", gap: 14 }}>
          <h2 style={{ margin: 0, fontSize: 16 }}>Tenant-Isolated Blind-Index Search (HMAC-SHA3-256)</h2>
          <form onSubmit={handleIndex} style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <input value={docKey} onChange={(e) => setDocKey(e.target.value)} placeholder="Object Key" style={inputStyle} />
            <input value={docText} onChange={(e) => setDocText(e.target.value)} placeholder="Keywords / Metadata" style={inputStyle} />
            <button type="submit" style={{ ...btnStyle, background: "#0f766e" }}>Index Blind Tokens</button>
          </form>
          <form onSubmit={handleSearch} style={{ display: "flex", gap: 8 }}>
            <input value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)} placeholder="invoice AND 2026 NOT draft" style={inputStyle} />
            <button type="submit" style={btnStyle}>Search</button>
          </form>
          <div style={{ fontSize: 13, color: "#cbd5e1" }}>
            Hits ({searchHits.length}): {searchHits.length ? searchHits.join(", ") : "None"}
          </div>
        </div>
      </section>

      {/* CBOM Audit Ledger */}
      <section style={cardStyle}>
        <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
          <Terminal size={18} color="#38bdf8" />
          <h2 style={{ margin: 0, fontSize: 16 }}>Cryptographic Bill of Materials (CBOM) Audit Ledger</h2>
        </div>
        <div style={{ overflowX: "auto" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
            <thead>
              <tr style={{ textAlign: "left", borderBottom: "1px solid #1f2937", color: "#94a3b8" }}>
                <th style={{ padding: "8px 6px" }}>Object Key</th>
                <th style={{ padding: "8px 6px" }}>Pre-Migration</th>
                <th style={{ padding: "8px 6px" }}>Post-Migration</th>
                <th style={{ padding: "8px 6px" }}>Header</th>
                <th style={{ padding: "8px 6px" }}>ML-DSA-65 Sig</th>
              </tr>
            </thead>
            <tbody>
              {cbom.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ padding: 14, color: "#64748b" }}>No re-wrap proofs recorded yet for {tenantId}.</td>
                </tr>
              ) : (
                cbom.map((r, i) => (
                  <tr key={i} style={{ borderBottom: "1px solid #1f2937" }}>
                    <td style={{ padding: "8px 6px", fontFamily: "monospace" }}>{r.object_key}</td>
                    <td style={{ padding: "8px 6px" }}>{r.pre_algorithm}</td>
                    <td style={{ padding: "8px 6px", color: "#34d399" }}>{r.post_algorithm}</td>
                    <td style={{ padding: "8px 6px" }}>{r.header_bytes_written} B</td>
                    <td style={{ padding: "8px 6px", fontFamily: "monospace" }}>
                      {r.mldsa65_signature_hex ? `${r.mldsa65_signature_hex.slice(0, 18)}...` : "unsigned"}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </main>
  );
}
