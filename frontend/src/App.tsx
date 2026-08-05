import { useEffect, useRef, useState } from "react";
import { ConnectButton } from "@rainbow-me/rainbowkit";
import { useAccount } from "wagmi";
import { parseEther, formatEther } from "viem";
import * as THREE from "three";
import {
  createTarget, fundTarget, submitReport, score, classify, reward,
  getReport, getStats, getPool, getRewardEstimate, listAll,
  ReportView, ReportRow, Stats, Pool,
} from "./contractService";
import { CONTRACT_ADDRESS } from "./chain";

type Hex = `0x${string}`;
const PHASE_LABEL = ["submitted", "verified", "classified", "rewarded", "rejected"];
const METRICS: { key: keyof ReportView["vector"]; label: string }[] = [
  { key: "av", label: "AV" }, { key: "ac", label: "AC" }, { key: "pr", label: "PR" }, { key: "ui", label: "UI" },
  { key: "s", label: "S" }, { key: "c", label: "C" }, { key: "i", label: "I" }, { key: "a", label: "A" },
];

function shortAddr(a: string): string { return a && a.length > 12 ? `${a.slice(0, 6)}...${a.slice(-4)}` : a || "-"; }
async function copyText(t: string) { try { await navigator.clipboard.writeText(t); } catch { /* clipboard blocked */ } }
const toWei = (g: string): bigint => { try { return parseEther((g || "0").trim()); } catch { return 0n; } };
const gen = (wei: string): string => { try { return formatEther(BigInt(wei || "0")); } catch { return wei || "0"; } };

function HeroShader() {
  const ref = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    const host = ref.current; if (!host) return;
    const w = host.clientWidth, h = host.clientHeight;
    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    renderer.setSize(w, h, false); renderer.setPixelRatio(Math.min(2, window.devicePixelRatio));
    host.appendChild(renderer.domElement);
    const scene = new THREE.Scene(), camera = new THREE.OrthographicCamera(-1, 1, 1, -1, 0, 1);
    const u = { iTime: { value: 0 }, iRes: { value: new THREE.Vector2(w, h) } };
    const mat = new THREE.ShaderMaterial({
      uniforms: u,
      vertexShader: `void main(){gl_Position=vec4(position,1.0);}`,
      fragmentShader: `precision highp float; uniform float iTime; uniform vec2 iRes;
        float hash(vec2 p){return fract(sin(dot(p,vec2(127.1,311.7)))*43758.5453);}
        float noise(vec2 p){vec2 i=floor(p),f=fract(p); float a=hash(i),b=hash(i+vec2(1,0)),c=hash(i+vec2(0,1)),d=hash(i+vec2(1,1)); vec2 u=f*f*(3.0-2.0*f); return mix(mix(a,b,u.x),mix(c,d,u.x),u.y);}
        void main(){vec2 uv=gl_FragCoord.xy/iRes; vec2 p=uv*2.0-1.0; p.x*=iRes.x/iRes.y;
          float t=iTime*0.06;
          float n=noise(p*1.6+vec2(t,-t*0.5))*0.5+noise(p*3.4-vec2(t*0.3,t*0.7))*0.4;
          vec3 deep=vec3(0.10,0.05,0.08), cool=vec3(0.24,0.10,0.14), amber=vec3(1.0,0.66,0.30);
          vec3 col=mix(deep, cool, smoothstep(0.20,0.80,n));
          col=mix(col, amber*0.85, smoothstep(0.74,0.97,n));
          float v=1.0-smoothstep(0.55,1.05,length(p)*0.6); col*=mix(0.55,1.0,v);
          gl_FragColor=vec4(col,1.0);}`,
    });
    const mesh = new THREE.Mesh(new THREE.PlaneGeometry(2, 2), mat); scene.add(mesh);
    let raf = 0; const t0 = performance.now();
    const tick = () => { u.iTime.value = (performance.now() - t0) * 0.001; renderer.render(scene, camera); raf = requestAnimationFrame(tick); }; tick();
    const ro = new ResizeObserver(() => { const W = host.clientWidth, H = host.clientHeight; renderer.setSize(W, H, false); u.iRes.value.set(W, H); }); ro.observe(host);
    return () => { cancelAnimationFrame(raf); ro.disconnect(); host.removeChild(renderer.domElement); mesh.geometry.dispose(); mat.dispose(); renderer.dispose(); };
  }, []);
  return <div ref={ref} className="shader" />;
}

export function App() {
  const { address, isConnected } = useAccount();
  const acct = address as Hex | undefined;
  const [showSubmit, setShowSubmit] = useState(false);
  const [showFund, setShowFund] = useState(false);
  const [showCreate, setShowCreate] = useState(false);
  const [targetId, setTargetId] = useState("0");
  const [claimDigest, setClaimDigest] = useState("");
  const [evidenceUrl, setEvidenceUrl] = useState("");
  const [evidenceDigest, setEvidenceDigest] = useState("");
  const [report, setReport] = useState("");
  const [fundTargetId, setFundTargetId] = useState("0");
  const [funding, setFunding] = useState("100");
  const [targetName, setTargetName] = useState("");
  const [targetScope, setTargetScope] = useState("");
  const [evidencePolicy, setEvidencePolicy] = useState("");
  const [createFunding, setCreateFunding] = useState("100");

  const [rows, setRows] = useState<ReportRow[]>([]);
  const [stats, setStats] = useState<Stats>({ targets: 0, submitted: 0, classified: 0, critical: 0, rejected: 0 });
  const [pool, setPool] = useState<Pool>({ pool: "0", paidOut: "0" });
  const [selId, setSelId] = useState<number | null>(null);
  const [sel, setSel] = useState<ReportView | null>(null);
  const [estimate, setEstimate] = useState<string>("0");
  const [busy, setBusy] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [netErr, setNetErr] = useState(false);

  async function refreshAll() {
    if (typeof document !== "undefined" && document.hidden) return;
    try {
      const [s, p, l] = await Promise.all([getStats(), getPool(), listAll(80)]);
      setStats(s); setPool(p); setRows(l);
      if (selId != null) { try { setSel(await getReport(selId)); } catch { /* keep */ } }
      setNetErr(false);
    } catch { setNetErr(true); }
  }
  useEffect(() => {
    refreshAll();
    const t = setInterval(refreshAll, 12000);
    const onVis = () => { if (!document.hidden) refreshAll(); };
    document.addEventListener("visibilitychange", onVis);
    return () => { clearInterval(t); document.removeEventListener("visibilitychange", onVis); };
  }, []);
  async function select(id: number) {
    setSelId(id);
    try { setSel(await getReport(id)); } catch { setSel(null); }
    try { setEstimate(await getRewardEstimate(id)); } catch { setEstimate("0"); }
  }
  async function run<T>(label: string, fn: () => Promise<T>): Promise<T | undefined> {
    setBusy(label); setNote("");
    try { return await fn(); } catch (e) { setNote(String((e as Error).message || e).slice(0, 220)); return undefined; }
    finally { setBusy(null); refreshAll(); }
  }
  async function onSubmit() {
    if (!acct) return;
    const idNumber = Number(targetId);
    if (!Number.isInteger(idNumber) || idNumber < 0) return setNote("Valid target ID required.");
    if (!/^(0x)?[0-9a-fA-F]{64}$/.test(claimDigest.trim())) return setNote("Claim digest must be SHA-256.");
    if (!evidenceUrl.trim().startsWith("https://")) return setNote("Evidence URL must use HTTPS.");
    if (!/^(0x)?[0-9a-fA-F]{64}$/.test(evidenceDigest.trim())) return setNote("Evidence digest must be SHA-256.");
    if (report.trim().length < 80) return setNote("Report must be at least 80 characters.");
    const id = await run("Submitting report", () => submitReport(acct, idNumber, claimDigest, evidenceUrl, evidenceDigest, report));
    if (id != null) {
      setSelId(id); setClaimDigest(""); setEvidenceUrl(""); setEvidenceDigest("");
      setReport(""); setShowSubmit(false);
    }
  }
  async function onScore() { if (!acct || selId == null) return; await run("Scoring CVSS", () => score(acct, selId)); }
  async function onClassify() { if (!acct || selId == null) return; await run("Classifying severity", () => classify(acct, selId)); }
  async function onReward() { if (!acct || selId == null) return; await run("Paying reward", () => reward(acct, selId)); }
  async function onFund() {
    if (!acct) return;
    const id = Number(fundTargetId);
    if (!Number.isInteger(id) || id < 0) return setNote("Valid target ID required.");
    if (toWei(funding) <= 0n) return setNote("Amount must be > 0 GEN.");
    await run("Funding target", () => fundTarget(acct, id, toWei(funding)));
    setShowFund(false);
  }
  async function onCreateTarget() {
    if (!acct) return;
    if (targetName.trim().length < 2) return setNote("Target name required.");
    if (targetScope.trim().length < 20) return setNote("Scope must be at least 20 characters.");
    if (evidencePolicy.trim().length < 10) return setNote("Evidence policy must be at least 10 characters.");
    if (toWei(createFunding) <= 0n) return setNote("Sponsor funding must be > 0 GEN.");
    const id = await run("Creating sponsored target", () => createTarget(acct, targetName, targetScope, evidencePolicy, toWei(createFunding)));
    if (id != null) {
      setTargetId(String(id)); setFundTargetId(String(id)); setTargetName("");
      setTargetScope(""); setEvidencePolicy(""); setShowCreate(false);
    }
  }

  return (
    <div className="app-root">
      <section className="hero">
        <HeroShader />
        <div className="hero-content">
          <div className="brand-row"><span className="wm">SeverityDesk</span><span className="brand-sub">SeverityDesk · vulnerability bounty triage</span></div>
          <h1 className="hero-title">Severity, <em>scored on the evidence</em>.</h1>
          <p className="hero-sub">Sponsors fund scoped targets. Validators verify immutable evidence, reconstruct the CVSS vector, and the contract deterministically computes the score and payout.</p>
          <p className="prov">Source : rapport de vulnérabilité soumis on-chain — jugé par les validateurs GenLayer via <code>gl.nondet</code> sur testnet-asimov.</p>
          <div className="hero-cta"><button className="btn-amber" onClick={() => setShowSubmit(true)}>submit a report →</button><button className="btn-ghost" onClick={() => setShowCreate(true)}>create bounty</button><button className="btn-ghost" onClick={() => setShowFund(true)}>fund target</button><span className="hero-stats">target pools <b>{gen(pool.pool)}</b> GEN · paid <b>{gen(pool.paidOut)}</b> GEN</span></div>
        </div>
        <div className="net-pill"><span className="net-dot" /><span>asimov · {netErr ? "reconnecting…" : "live"}</span></div>
      </section>

      <section className="stats-strip">
        <div className="stat"><span className="stat-cap">targets</span><span className="stat-num">{stats.targets}</span><i className="stat-rule" /></div>
        <div className="stat"><span className="stat-cap">classified</span><span className="stat-num">{stats.classified}</span><i className="stat-rule" /></div>
        <div className="stat"><span className="stat-cap">critical</span><span className="stat-num">{stats.critical}</span><i className="stat-rule" /></div>
        <div className="stat"><span className="stat-cap">rejected</span><span className="stat-num">{stats.rejected}</span><i className="stat-rule" /></div>
      </section>

      <section className="ledger-feed">
        <div className="feed-h"><span className="cap">register · reports</span><span className="cap-r">{rows.length} on file</span></div>
        {rows.length === 0 ? (<div className="empty"><h3>No reports yet.</h3><p>Tap <b>submit a report</b> to seed the register.</p></div>) : rows.map((r) => (
          <button key={r.id} className={`mat-card ${selId === r.id ? "sel" : ""}`} onClick={() => select(r.id)} aria-label={`Report ${r.id}, ${r.target}, ${r.severity || "pending"}`}>
            <div className={`stamp det-${r.severity || "pending"}`}>{(r.cvssX10 / 10).toFixed(1)}</div>
            <div className="mat-body">
              <div className="mat-h"><span className="mat-id">report <code>#{r.id}</code></span><span className={`badge det-${r.severity || "pending"}`}>{r.severity || "pending"}</span></div>
              <h3 className="mat-title">{r.target}</h3>
              <div className="mat-meta"><span>{PHASE_LABEL[r.phase]}</span><span>·</span><code>researcher {shortAddr(r.researcher)}</code><span>·</span><code className="amber">CVSS {(r.cvssX10 / 10).toFixed(1)}</code></div>
            </div>
          </button>
        ))}
      </section>

      {sel && selId != null && (
        <section className="detail-panel">
          <div className="det-h"><span className="cap">severity · report #{selId}</span><span className={`badge det-${sel.severity || "pending"}`}>{sel.severity || "pending"}</span></div>
          <h2 className="det-title">{sel.target}</h2>
          <div className="kv-row">
            <div className="kv"><span>researcher</span><code>{shortAddr(sel.researcher)}</code></div>
            <div className="kv"><span>target</span><code>#{sel.targetId}</code></div>
            <div className="kv"><span>CVSS</span><code className="amber">{(sel.cvssX10 / 10).toFixed(1)}</code></div>
            <div className="kv"><span>reward paid</span><code>{gen(sel.rewardPaid)} GEN</code></div>
            <div className="kv"><span>phase</span><code>{PHASE_LABEL[sel.phase]}</code></div>
          </div>

          <div className="signal-grid">
            {METRICS.map((m) => (
              <div key={m.key} className="sig-chip"><span className="sig-label">{m.label}</span><span className="sig-count">{sel.vector[m.key]}</span></div>
            ))}
          </div>

          <div className="evidence"><span className="cap-sm">report</span><pre>{sel.report}</pre></div>
          <div className="evidence"><span className="cap-sm">verifiable evidence</span><pre><a href={sel.evidenceUrl} target="_blank" rel="noreferrer">{sel.evidenceUrl}</a>{"\n"}sha256: {sel.evidenceDigest}{"\n"}claim: {sel.claimDigest}</pre></div>
          {sel.rationale && <div className="evidence rationale"><span className="cap-sm">rationale</span><pre>{sel.rationale}</pre></div>}

          {sel.phase === 0 && (<><span className="cap-sm">step 2 · verify evidence + derive CVSS</span><button className="btn-amber" disabled={!isConnected || !!busy} onClick={onScore}>verify & score</button></>)}
          {sel.phase === 1 && (<><span className="cap-sm">step 3 · classify</span><button className="btn-amber" disabled={!isConnected || !!busy} onClick={onClassify}>classify</button></>)}
          {sel.phase === 2 && (
            <>
              <span className="cap-sm">step 4 · reward</span>
              <p className="form-help">Estimated reward: <code>{gen(estimate)} GEN</code> (pool × CVSS / 100).</p>
              <button className="btn-amber" disabled={!isConnected || !!busy || sel.severity === "LOW"} onClick={onReward}>reward</button>
              {sel.severity === "LOW" && <p className="form-help">Low severity — no bounty.</p>}
            </>
          )}
          {sel.phase === 3 && <p className="form-help">Rewarded. Paid: <code>{gen(sel.rewardPaid)} GEN</code>.</p>}
          {sel.phase === 4 && <p className="form-help">Rejected by validator consensus. This report cannot be classified or paid.</p>}
        </section>
      )}

      {showSubmit && (
        <div className="modal-back" onClick={() => setShowSubmit(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="mod-h"><h3>submit a report</h3><button className="mod-x" onClick={() => setShowSubmit(false)}>×</button></div>
            <label>sponsor target ID</label><input value={targetId} onChange={(e) => setTargetId(e.target.value)} placeholder="0" />
            <label>claim digest (SHA-256 canonical component | root cause | impact)</label><input value={claimDigest} onChange={(e) => setClaimDigest(e.target.value)} placeholder="64 hex characters" />
            <label>immutable evidence URL (HTTPS)</label><input value={evidenceUrl} onChange={(e) => setEvidenceUrl(e.target.value)} placeholder="https://..." />
            <label>evidence content digest (SHA-256)</label><input value={evidenceDigest} onChange={(e) => setEvidenceDigest(e.target.value)} placeholder="64 hex characters" />
            <label>vulnerability report (at least 80 chars)</label><textarea value={report} onChange={(e) => setReport(e.target.value)} placeholder="Attack vector, preconditions, impact, and exact reproduction..." />
            <button className="btn-amber pill" disabled={!isConnected || !!busy || report.trim().length < 80} onClick={onSubmit}>submit_report →</button>
          </div>
        </div>
      )}
      {showCreate && (
        <div className="modal-back" onClick={() => setShowCreate(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="mod-h"><h3>create a sponsored bounty target</h3><button className="mod-x" onClick={() => setShowCreate(false)}>×</button></div>
            <label>target name</label><input value={targetName} onChange={(e) => setTargetName(e.target.value)} placeholder="VaultManager" />
            <label>approved scope</label><textarea value={targetScope} onChange={(e) => setTargetScope(e.target.value)} placeholder="Exact contracts, components, versions, and exclusions..." />
            <label>evidence policy</label><textarea value={evidencePolicy} onChange={(e) => setEvidencePolicy(e.target.value)} placeholder="Required reproduction artifact and proof format..." />
            <label>initial sponsor funding (GEN)</label><input value={createFunding} onChange={(e) => setCreateFunding(e.target.value)} />
            <button className="btn-amber pill" disabled={!isConnected || !!busy} onClick={onCreateTarget}>create_target →</button>
          </div>
        </div>
      )}
      {showFund && (
        <div className="modal-back" onClick={() => setShowFund(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="mod-h"><h3>fund a sponsored target</h3><button className="mod-x" onClick={() => setShowFund(false)}>×</button></div>
            <label>target ID</label><input value={fundTargetId} onChange={(e) => setFundTargetId(e.target.value)} placeholder="0" />
            <label>amount (GEN)</label><input value={funding} onChange={(e) => setFunding(e.target.value)} placeholder="e.g. 100" />
            <p className="form-help">Only the target sponsor can add funds. Total target pools: <code>{gen(pool.pool)} GEN</code></p>
            <button className="btn-amber pill" disabled={!isConnected || !!busy} onClick={onFund}>fund_target →</button>
          </div>
        </div>
      )}

      <div className="net-pill bot-l"><button type="button" className="contract-link copybtn" aria-label="Copier l'adresse du contrat" onClick={() => copyText(CONTRACT_ADDRESS)}><span>contract</span><code>{shortAddr(CONTRACT_ADDRESS)}</code> ⧉</button></div>
      <ConnectButton.Custom>{({ openConnectModal, account }) => (<button className="conn-pill" onClick={openConnectModal}>{account ? shortAddr(account.address) : "connect"}</button>)}</ConnectButton.Custom>
      {(busy || note) && <div className="toast">{busy ? `${busy}...` : note}</div>}
    </div>
  );
}
