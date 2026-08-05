import { createClient, createAccount } from "genlayer-js";
import { testnetAsimov } from "genlayer-js/chains";
import { TransactionStatus } from "genlayer-js/types";
import { CONTRACT_ADDRESS, GENLAYER_NETWORK } from "./chain";

type Hex = `0x${string}`;
const TIMEOUT_MS = 240_000;

export type Severity = "LOW" | "MEDIUM" | "CRITICAL" | "";

export interface CvssVector {
  av: string; ac: string; pr: string; ui: string; s: string; c: string; i: string; a: string;
}

export interface ReportView {
  researcher: string;
  targetId: number;
  target: string;
  claimDigest: string;
  evidenceUrl: string;
  evidenceDigest: string;
  report: string;
  cvssX10: number;
  vector: CvssVector;
  rewardPaid: string;
  phase: number;
  severity: Severity;
  verified: boolean;
  rationale: string;
}
export interface ReportRow extends ReportView { id: number; }

export interface TargetView {
  sponsor: string;
  name: string;
  scope: string;
  evidencePolicy: string;
  pool: string;
  paidOut: string;
  active: boolean;
  reportCount: number;
}
export interface Stats { targets: number; submitted: number; classified: number; critical: number; rejected: number; }
export interface Pool { pool: string; paidOut: string; }

function readClient() { return createClient({ chain: testnetAsimov, account: createAccount() }); }
function writeClient(account: Hex) { return createClient({ chain: testnetAsimov, account }); }
async function ensureConnected(client: any) { try { if (typeof client.connect === "function") await client.connect(GENLAYER_NETWORK); } catch { /* noop */ } }
async function waitAccepted(client: any, hash: Hex) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error("Transaction timed out")), TIMEOUT_MS); });
  try { await Promise.race([client.waitForTransactionReceipt({ hash: hash as never, status: TransactionStatus.ACCEPTED, interval: 5000, retries: 64 }), timeout]); }
  finally { if (timer) clearTimeout(timer); }
}
function pick(obj: any, key: string, idx: number): any { if (obj == null) return undefined; if (Array.isArray(obj)) return obj[idx]; if (typeof obj === "object" && key in obj) return obj[key]; return undefined; }
async function write(account: Hex, functionName: string, args: any[], value = 0n): Promise<void> {
  const wc = writeClient(account); await ensureConnected(wc);
  const h = (await wc.writeContract({ address: CONTRACT_ADDRESS as Hex, functionName, args, value })) as Hex;
  await waitAccepted(wc, h);
}

// ---- Lifecycle: sponsor target -> submit -> verify/score -> classify -> reward ----

export async function createTarget(account: Hex, name: string, scope: string, evidencePolicy: string, wei: bigint): Promise<number> {
  await write(account, "create_target", [name.trim(), scope.trim(), evidencePolicy.trim()], wei);
  const s = await getStats();
  return s.targets - 1;
}
export async function fundTarget(account: Hex, targetId: number, wei: bigint): Promise<void> {
  await write(account, "fund_target", [targetId], wei);
}
export async function submitReport(
  account: Hex,
  targetId: number,
  claimDigest: string,
  evidenceUrl: string,
  evidenceDigest: string,
  report: string,
): Promise<number> {
  await write(account, "submit_report", [
    targetId,
    claimDigest.trim(),
    evidenceUrl.trim(),
    evidenceDigest.trim(),
    report.trim(),
  ]);
  const s = await getStats();
  return s.submitted - 1;
}
export async function score(account: Hex, id: number): Promise<void> { await write(account, "score", [id]); }
export async function classify(account: Hex, id: number): Promise<void> { await write(account, "classify", [id]); }
export async function reward(account: Hex, id: number): Promise<void> { await write(account, "reward", [id]); }

// ---- Views ----

function decodeVector(v: any): CvssVector {
  const at = (k: string, idx: number) => String(pick(v, k, idx) ?? "?");
  return { av: at("av", 0), ac: at("ac", 1), pr: at("pr", 2), ui: at("ui", 3), s: at("s", 4), c: at("c", 5), i: at("i", 6), a: at("a", 7) };
}

export async function getReport(id: number): Promise<ReportView> {
  const r: any = await readClient().readContract({ address: CONTRACT_ADDRESS as Hex, functionName: "get_report", args: [id] });
  return {
    researcher: String(pick(r, "researcher", 0) ?? ""),
    targetId: Number(pick(r, "target_id", 1) ?? 0),
    target: String(pick(r, "target", 2) ?? ""),
    claimDigest: String(pick(r, "claim_digest", 3) ?? ""),
    evidenceUrl: String(pick(r, "evidence_url", 4) ?? ""),
    evidenceDigest: String(pick(r, "evidence_digest", 5) ?? ""),
    report: String(pick(r, "report", 6) ?? ""),
    cvssX10: Number(pick(r, "cvss_x10", 7) ?? 0),
    vector: decodeVector(pick(r, "vector", 8)),
    rewardPaid: String(pick(r, "reward_paid", 9) ?? "0"),
    phase: Number(pick(r, "phase", 10) ?? 0),
    severity: String(pick(r, "severity", 11) ?? "") as Severity,
    verified: Boolean(pick(r, "verified", 12) ?? false),
    rationale: String(pick(r, "rationale", 13) ?? ""),
  };
}

export async function getTarget(id: number): Promise<TargetView> {
  const r: any = await readClient().readContract({ address: CONTRACT_ADDRESS as Hex, functionName: "get_target", args: [id] });
  return {
    sponsor: String(pick(r, "sponsor", 0) ?? ""),
    name: String(pick(r, "name", 1) ?? ""),
    scope: String(pick(r, "scope", 2) ?? ""),
    evidencePolicy: String(pick(r, "evidence_policy", 3) ?? ""),
    pool: String(pick(r, "pool", 4) ?? "0"),
    paidOut: String(pick(r, "paid_out", 5) ?? "0"),
    active: Boolean(pick(r, "active", 6) ?? false),
    reportCount: Number(pick(r, "report_count", 7) ?? 0),
  };
}

export async function getRewardEstimate(id: number): Promise<string> {
  const raw = String(await readClient().readContract({ address: CONTRACT_ADDRESS as Hex, functionName: "get_reward_estimate", args: [id] }) ?? "");
  const kv = raw.split("|").find((x) => x.startsWith("estimate="));
  return kv ? kv.split("=")[1] : "0";
}
export async function getMetricLevels(key: string): Promise<string> {
  return String(await readClient().readContract({ address: CONTRACT_ADDRESS as Hex, functionName: "get_metric_levels", args: [key] }) ?? "");
}
export async function describeMetric(key: string): Promise<string> {
  return String(await readClient().readContract({ address: CONTRACT_ADDRESS as Hex, functionName: "describe_metric", args: [key] }) ?? "");
}
export async function describeClasses(): Promise<string> {
  return String(await readClient().readContract({ address: CONTRACT_ADDRESS as Hex, functionName: "describe_classes", args: [] }) ?? "");
}

export async function getPool(): Promise<Pool> {
  const { targets } = await getStats();
  const rows = await Promise.all(Array.from({ length: targets }, (_, id) => getTarget(id)));
  return {
    pool: rows.reduce((sum, row) => sum + BigInt(row.pool || "0"), 0n).toString(),
    paidOut: rows.reduce((sum, row) => sum + BigInt(row.paidOut || "0"), 0n).toString(),
  };
}
// get_stats -> "targets||submitted||classified||critical||rejected"
export async function getStats(): Promise<Stats> {
  const r: any = await readClient().readContract({ address: CONTRACT_ADDRESS as Hex, functionName: "get_stats", args: [] });
  const p = String(r).split("||").map((x) => Number(x) || 0);
  return {
    targets: p[0] || 0,
    submitted: p[1] || 0,
    classified: p[2] || 0,
    critical: p[3] || 0,
    rejected: p[4] || 0,
  };
}

export async function listAll(maxRows = 80): Promise<ReportRow[]> {
  const { submitted } = await getStats();
  if (submitted === 0) return [];
  const ids: number[] = [];
  for (let i = submitted - 1; i >= 0 && i >= submitted - maxRows; i--) ids.push(i);
  const rows = await Promise.all(ids.map(async (id) => { try { const c = await getReport(id); return { id, ...c }; } catch { return null; } }));
  return rows.filter((r): r is ReportRow => r !== null);
}
