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

const TEMPLATE = `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="UTF-8" /><meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>sniffr · security posture</title>
<script src="https://cdn.tailwindcss.com"></script>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
 body{background:#faf9f6;font-family:'Inter',sans-serif;color:#14130f;-webkit-font-smoothing:antialiased}
 .num{font-feature-settings:'tnum' on;letter-spacing:-.02em}.mono{font-family:'JetBrains Mono',monospace}
 .section h2{font-size:11px;font-weight:700;letter-spacing:.18em;text-transform:uppercase;color:#6b6a62;margin:0 0 16px}
 table{border-collapse:collapse;width:100%;font-size:13px}
 thead th{background:#f3f0ea;text-align:left;padding:10px 14px;font-size:10.5px;font-weight:700;letter-spacing:.07em;text-transform:uppercase;color:#6b6a62}
 tbody td{padding:9px 14px;border-bottom:1px solid #e8e6df;vertical-align:top}
 tbody tr:nth-child(even){background:#fbfaf6}tbody tr:hover{background:#f3f0ea}
 .card{background:#fff;border:1px solid #e8e6df;border-radius:16px;box-shadow:0 1px 0 #f0ece4}
 .pill{display:inline-flex;align-items:center;gap:5px;font-size:11px;font-weight:600;padding:3px 9px;border-radius:999px}
 .sev-critical{background:#fbe9e7;color:#9c2a25}.sev-high{background:#fbeee0;color:#b35413}
 .sev-medium{background:#fdf6e3;color:#8a6d1a}.sev-low{background:#eef2f8;color:#2348b8}.sev-info{background:#eee;color:#555}
</style></head><body>
<div class="max-w-6xl mx-auto px-6 md:px-8 py-12">
 <header class="pb-7 mb-9 border-b border-[#e8e6df]">
  <div class="flex items-baseline justify-between flex-wrap gap-3">
   <div>
    <div class="text-[11px] font-semibold tracking-[0.22em] uppercase text-[#9c2a25] mb-2">Machine Security Posture</div>
    <h1 class="text-5xl font-black tracking-tight">sniffr<span class="text-[#9c2a25]">.</span></h1>
   </div>
   <div id="meta" class="text-xs text-[#6b6a62] text-right shrink-0"></div>
  </div>
 </header>
 <section class="section mb-11"><h2>Posture</h2>
  <div class="grid grid-cols-2 md:grid-cols-4 gap-4" id="kpis"></div>
 </section>
 <section class="section mb-11"><h2>Findings · Breakdown</h2>
  <div class="grid lg:grid-cols-3 gap-4">
   <div class="lg:col-span-2 card p-5"><div class="text-sm font-semibold mb-3">By category</div><div style="position:relative;height:260px"><canvas id="cat"></canvas></div></div>
   <div class="card p-5"><div class="text-sm font-semibold mb-3">By severity</div><div style="position:relative;height:260px"><canvas id="sev"></canvas></div></div>
  </div>
  <div class="card p-5 mt-4"><div class="text-sm font-semibold mb-3">Posture trend</div><div style="position:relative;height:180px"><canvas id="trend"></canvas></div></div>
 </section>
 <section class="section mb-11"><h2>Findings</h2>
  <div class="card overflow-hidden"><table><thead><tr><th>Sev</th><th>Title</th><th>Resource</th><th>Evidence</th><th>Fix</th></tr></thead><tbody id="rows"></tbody></table></div>
 </section>
 <footer class="mt-10 pt-6 border-t border-[#e8e6df] text-xs text-[#6b6a62] flex justify-between"><span>sniffr — machine security analysis system</span><span class="mono">auto-generated · do not edit</span></footer>
</div>
<script>
const D=/*__DATA__*/;
const SC={critical:'#9c2a25',high:'#b35413',medium:'#8a6d1a',low:'#2348b8',info:'#888'};
document.getElementById('meta').innerHTML=
 '<div>Host: <b class="text-[#14130f]">'+D.scan.host+' ('+D.scan.os+')</b></div>'+
 '<div>Scope: <span class="mono text-[#14130f]">'+D.scan.root+'</span></div>'+
 '<div class="mono">'+new Date(D.scan.when).toLocaleString()+'</div>';
const gColor=D.scan.score>=75?'#1f7a3a':D.scan.score>=50?'#8a6d1a':'#9c2a25';
document.getElementById('kpis').innerHTML=[
 ['Posture Score','<span style="color:'+gColor+'">'+D.scan.score+'<span class="text-lg text-[#6b6a62] font-bold">/100</span></span>','<span class="pill sev-'+(D.scan.score>=75?'low':D.scan.score>=50?'medium':'critical')+'">'+D.scan.grade+'</span>'],
 ['Total Findings',D.scan.total,'<span class="text-xs text-[#6b6a62]">across all probes</span>'],
 ['Critical + High','<span class="text-[#9c2a25]">'+(D.sev.critical+D.sev.high)+'</span>','<span class="text-xs text-[#6b6a62]">need action now</span>'],
 ['Categories',Object.keys(D.cats).length,'<span class="text-xs text-[#6b6a62]">checked</span>'],
].map(function(k){return '<div class="card p-5"><div class="text-[11px] font-semibold uppercase tracking-wider text-[#6b6a62] mb-2">'+k[0]+'</div><div class="text-4xl font-black num">'+k[1]+'</div><div class="text-xs mt-2">'+k[2]+'</div></div>'}).join('');
document.getElementById('rows').innerHTML=D.findings.map(function(f){return '<tr><td><span class="pill sev-'+f.sev+'">'+f.sev+'</span></td><td class="font-semibold">'+f.title+'</td><td class="mono text-xs">'+f.res+(f.line?':'+f.line:'')+'</td><td class="mono text-xs text-[#9c2a25]">'+f.ev+'</td><td class="text-xs text-[#6b6a62]">'+f.fix+'</td></tr>'}).join('') || '<tr><td colspan="5" class="text-center text-[#6b6a62] py-8">No findings. Clean machine.</td></tr>';
const cats=Object.entries(D.cats).sort((a,b)=>b[1]-a[1]);
new Chart(cat,{type:'bar',data:{labels:cats.map(c=>c[0]),datasets:[{data:cats.map(c=>c[1]),backgroundColor:'#c96442',borderRadius:5}]},options:{indexAxis:'y',responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{grid:{color:'#f0ece4'},ticks:{precision:0}},y:{grid:{display:false}}}}});
const se=['critical','high','medium','low','info'].filter(s=>D.sev[s]>0);
new Chart(sev,{type:'doughnut',data:{labels:se,datasets:[{data:se.map(s=>D.sev[s]),backgroundColor:se.map(s=>SC[s]),borderColor:'#fff',borderWidth:2}]},options:{responsive:true,maintainAspectRatio:false,cutout:'62%',plugins:{legend:{position:'bottom',labels:{usePointStyle:true,boxWidth:8,font:{size:11}}}}}});
new Chart(trend,{type:'line',data:{labels:D.trend.map((_,i)=>i+1),datasets:[{data:D.trend,borderColor:'#1f7a3a',backgroundColor:'rgba(31,122,58,.08)',fill:true,tension:.35,borderWidth:2.5,pointRadius:3}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{grid:{display:false}},y:{grid:{color:'#f0ece4'},max:100,beginAtZero:true}}}});
</script></body></html>`;
