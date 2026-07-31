import { writeFileSync, mkdirSync, chmodSync } from "node:fs";
import { dirname } from "node:path";
import type { DB } from "../db.js";
import { findingsForScan } from "../db.js";
import { grade } from "../scorer.js";

interface ScanRow {
  id: number;
  started_at: string;
  finished_at: string;
  host: string;
  os: string;
  root: string;
  posture_score: number;
  crit: number;
  high: number;
  med: number;
  low: number;
  info: number;
}

const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export function renderHtml(db: DB, scanId: number, outPath: string): string {
  const scan = db.prepare("SELECT * FROM scans WHERE id=?").get(scanId) as ScanRow;
  const findings = findingsForScan(db, scanId).sort(
    (a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9)
  );
  const trend = (
    db.prepare(
      "SELECT id, posture_score FROM scans WHERE posture_score IS NOT NULL ORDER BY id DESC LIMIT 12"
    ).all() as { id: number; posture_score: number }[]
  ).reverse();

  const catCounts: Record<string, number> = {};
  const sevCounts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    catCounts[f.category] = (catCounts[f.category] || 0) + 1;
    sevCounts[f.severity] = (sevCounts[f.severity] || 0) + 1;
  }

  const data = {
    scan: {
      score: scan.posture_score ?? 0,
      grade: grade(scan.posture_score ?? 0),
      host: scan.host,
      os: scan.os,
      root: scan.root,
      when: scan.finished_at || scan.started_at,
      total: findings.length,
    },
    sev: sevCounts,
    cats: catCounts,
    trend: trend.map((t) => t.posture_score),
    findings: findings.map((f) => ({
      sev: f.severity,
      cat: f.category,
      title: f.title,
      res: f.resource,
      line: f.line,
      ev: f.evidence_masked,
      fix: f.remediation,
      status: f.status,
      conf: f.confidence,
    })),
  };

  const html = TEMPLATE.replace("/*__DATA__*/", JSON.stringify(data));
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, html);
  try {
    chmodSync(outPath, 0o600);
  } catch {
    /* ignore */
  }
  return outPath;
}

/** Self-contained — no CDN. */
const TEMPLATE = `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="UTF-8" /><meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>sniffr · security posture</title>
<style>
:root{--bg:#0f1419;--card:#1a222d;--border:#2a3544;--text:#e7ecf3;--muted:#8b9bb0;--accent:#3d9cf0;--crit:#f07178;--high:#ffb454;--med:#d4a017;--low:#7fd962}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 ui-sans-serif,system-ui,sans-serif}
.wrap{max-width:960px;margin:0 auto;padding:32px 20px}
h1{font-size:28px;margin:0 0 4px;letter-spacing:-.02em}h1 span{color:var(--accent)}
.meta{color:var(--muted);font-size:12px;margin-bottom:28px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:28px}
.card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:16px}
.card .l{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin-bottom:6px}
.card .v{font-size:28px;font-weight:700;font-variant-numeric:tabular-nums}
.bar{height:8px;background:var(--border);border-radius:4px;overflow:hidden;margin-top:8px}
.bar>i{display:block;height:100%;background:var(--accent)}
h2{font-size:11px;text-transform:uppercase;letter-spacing:.14em;color:var(--muted);margin:28px 0 12px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;padding:8px 10px;color:var(--muted);font-size:11px;text-transform:uppercase;border-bottom:1px solid var(--border)}
td{padding:8px 10px;border-bottom:1px solid var(--border);vertical-align:top}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600}
.sev-critical{background:#3a1a1c;color:var(--crit)}.sev-high{background:#3a2a14;color:var(--high)}
.sev-medium{background:#3a3214;color:var(--med)}.sev-low{background:#1a2e1a;color:var(--low)}.sev-info{background:#222;color:#aaa}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.ev{color:var(--crit)}.bars{display:flex;flex-direction:column;gap:6px}
.rowbar{display:flex;align-items:center;gap:8px;font-size:12px}
.rowbar .n{width:100px;color:var(--muted)}.rowbar .t{flex:1;height:6px;background:var(--border);border-radius:3px}
.rowbar .t>i{display:block;height:100%;background:var(--accent);border-radius:3px}
footer{margin-top:32px;padding-top:16px;border-top:1px solid var(--border);font-size:11px;color:var(--muted);display:flex;justify-content:space-between}
</style></head><body>
<div class="wrap">
 <h1>sniffr<span>.</span></h1>
 <div class="meta" id="meta"></div>
 <div class="grid" id="kpis"></div>
 <h2>By severity</h2>
 <div class="card bars" id="sevbars"></div>
 <h2>By category</h2>
 <div class="card bars" id="catbars"></div>
 <h2>Findings</h2>
 <div class="card" style="padding:0;overflow:auto">
  <table><thead><tr><th>Sev</th><th>Title</th><th>Resource</th><th>Evidence</th><th>Fix</th></tr></thead>
  <tbody id="rows"></tbody></table>
 </div>
 <footer><span>sniffr — offline dashboard</span><span class="mono">auto-generated</span></footer>
</div>
<script>
const D=/*__DATA__*/;
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
document.getElementById('meta').textContent=D.scan.host+' ('+D.scan.os+') · '+D.scan.root+' · '+new Date(D.scan.when).toLocaleString();
const g=D.scan.score>=75?'#7fd962':D.scan.score>=50?'#d4a017':'#f07178';
document.getElementById('kpis').innerHTML=[
 ['Posture',D.scan.score+'/100',D.scan.score],
 ['Findings',D.scan.total,null],
 ['Critical+High',(D.sev.critical||0)+(D.sev.high||0),null],
 ['Grade',D.scan.grade,null],
].map(k=>'<div class="card"><div class="l">'+esc(k[0])+'</div><div class="v" style="'+(k[0]==='Posture'?'color:'+g:'')+'">'+esc(k[1])+'</div>'+(k[2]!=null?'<div class="bar"><i style="width:'+k[2]+'%"></i></div>':'')+'</div>').join('');
const maxS=Math.max(1,...Object.values(D.sev));
document.getElementById('sevbars').innerHTML=['critical','high','medium','low','info'].filter(s=>D.sev[s]).map(s=>'<div class="rowbar"><span class="n">'+s+'</span><div class="t"><i style="width:'+(D.sev[s]/maxS*100)+'%;background:var(--'+({critical:'crit',high:'high',medium:'med',low:'low',info:'muted'}[s])+')"></i></div><span>'+D.sev[s]+'</span></div>').join('')||'<div class="meta">none</div>';
const cats=Object.entries(D.cats).sort((a,b)=>b[1]-a[1]);
const maxC=Math.max(1,...cats.map(c=>c[1]));
document.getElementById('catbars').innerHTML=cats.map(c=>'<div class="rowbar"><span class="n">'+esc(c[0])+'</span><div class="t"><i style="width:'+(c[1]/maxC*100)+'%"></i></div><span>'+c[1]+'</span></div>').join('')||'<div class="meta">none</div>';
document.getElementById('rows').innerHTML=D.findings.map(f=>'<tr><td><span class="pill sev-'+esc(f.sev)+'">'+esc(f.sev)+'</span></td><td>'+esc(f.title)+'</td><td class="mono">'+esc(f.res)+(f.line?':'+f.line:'')+'</td><td class="mono ev">'+esc(f.ev)+'</td><td style="color:var(--muted);font-size:12px">'+esc(f.fix)+'</td></tr>').join('')||'<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:24px">No findings. Clean.</td></tr>';
</script></body></html>`;
