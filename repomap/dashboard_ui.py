"""The single page of the admin dashboard. All repository-derived text is inserted with textContent, never as HTML.

Design: neutral surfaces, one blue accent, severity in the reserved status colours always paired with a distinct shape and a text label (never colour alone),
a stacked severity bar with a legend, light and dark themes (system default, toggle in the header), readable at phone width."""

PAGE = r"""<!doctype html>
<meta charset="utf-8">
<title>RepoMap | Pull-request reviews</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<style>
:root{
  --bg:#f5f5f3;--surface:#fcfcfb;--raised:#ffffff;--tx:#0b0b0b;--tx2:#52514e;--mu:#7a7973;--line:#e3e2dd;--soft:#efeeea;
  --accent:#2a78d6;--accent-soft:#e6f0fc;--accent-ink:#184f95;
  --crit:#d03b3b;--high:#ec835a;--med:#fab219;--low:#2a78d6;--ok:#0c8a0c;--bad:#d03b3b;
  --shadow:0 1px 2px rgba(11,11,11,.05),0 4px 14px rgba(11,11,11,.04);color-scheme:light}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){
  --bg:#121211;--surface:#1a1a19;--raised:#201f1e;--tx:#f0efec;--tx2:#c3c2b7;--mu:#9a998f;--line:#2f2e2c;--soft:#262523;
  --accent:#3987e5;--accent-soft:#16283d;--accent-ink:#9ec5f4;--ok:#35b535;--shadow:0 1px 2px rgba(0,0,0,.4),0 4px 14px rgba(0,0,0,.25);color-scheme:dark}}
:root[data-theme="dark"]{
  --bg:#121211;--surface:#1a1a19;--raised:#201f1e;--tx:#f0efec;--tx2:#c3c2b7;--mu:#9a998f;--line:#2f2e2c;--soft:#262523;
  --accent:#3987e5;--accent-soft:#16283d;--accent-ink:#9ec5f4;--ok:#35b535;--shadow:0 1px 2px rgba(0,0,0,.4),0 4px 14px rgba(0,0,0,.25);color-scheme:dark}
*{box-sizing:border-box}
html{background:var(--bg)}
body{margin:0;font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--tx);background:var(--bg)}
.wrap{max-width:1240px;margin:0 auto;padding:0 20px 64px}
header{background:var(--surface);border-bottom:1px solid var(--line)}
.bar{max-width:1240px;margin:0 auto;padding:14px 20px;display:flex;align-items:center;gap:14px;flex-wrap:wrap}
.logo{width:30px;height:30px;border-radius:8px;background:var(--accent);display:grid;place-items:center;color:#fff;font-weight:700;font-size:15px}
h1{font-size:17px;margin:0;font-weight:650;letter-spacing:-.01em}
.sub{color:var(--mu);font-size:12.5px}
.sp{flex:1}
.live{display:inline-flex;align-items:center;gap:7px;font-size:12.5px;color:var(--tx2)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--ok)}
.dot.on{animation:pulse 1.6s ease-in-out infinite}.dot.off{background:var(--mu);animation:none}
@keyframes pulse{0%,100%{box-shadow:0 0 0 0 rgba(12,138,12,.45)}50%{box-shadow:0 0 0 6px rgba(12,138,12,0)}}
@media (prefers-reduced-motion:reduce){.dot.on{animation:none}.fill{transition:none!important}}
button.tg{font:inherit;font-size:12.5px;color:var(--tx2);background:var(--soft);border:1px solid var(--line);border-radius:8px;padding:5px 10px;cursor:pointer}
button.tg:hover{color:var(--tx)}
button:focus-visible,tr.run:focus-visible,a:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin:22px 0}
.kpi{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:14px 16px;box-shadow:var(--shadow)}
.kpi .n{font-size:28px;font-weight:650;letter-spacing:-.02em;font-variant-numeric:tabular-nums;line-height:1.15}
.kpi .l{color:var(--mu);font-size:12.5px}
.kpi.sev{grid-column:span 2}
@media (max-width:620px){.kpi.sev{grid-column:auto}}
.stack{display:flex;gap:2px;height:12px;margin:10px 0 8px;border-radius:6px;overflow:hidden;background:var(--soft)}
.stack i{display:block;height:100%;min-width:2px}
.legend{display:flex;flex-wrap:wrap;gap:4px 14px;font-size:12.5px;color:var(--tx2)}
.legend b{font-variant-numeric:tabular-nums;color:var(--tx)}
.shape{display:inline-block;width:1.1em;text-align:center;font-size:.9em;margin-right:2px}
.sec-critical .shape,.s-critical{color:var(--crit)}.sec-high .shape,.s-high{color:var(--high)}.sec-medium .shape,.s-medium{color:var(--med)}.sec-low .shape,.s-low{color:var(--low)}.s-info,.sec-info .shape{color:var(--mu)}
.panel{background:var(--surface);border:1px solid var(--line);border-radius:14px;box-shadow:var(--shadow);overflow:hidden}
.ph{display:flex;align-items:baseline;justify-content:space-between;gap:10px;padding:13px 16px;border-bottom:1px solid var(--line)}
.ph h2{margin:0;font-size:14.5px;font-weight:650}
table{border-collapse:collapse;width:100%}
th{text-align:left;font-weight:600;font-size:12px;color:var(--mu);text-transform:uppercase;letter-spacing:.04em;padding:9px 16px;background:var(--surface);border-bottom:1px solid var(--line)}
td{padding:11px 16px;border-bottom:1px solid var(--line);vertical-align:middle}
tbody tr:last-child td{border-bottom:0}
tr.run{cursor:pointer;transition:background .12s}tr.run:hover{background:var(--soft)}tr.run.sel{background:var(--accent-soft)}
tr.run td:first-child{border-left:3px solid transparent}tr.run.sel td:first-child{border-left-color:var(--accent)}
.pr{font-weight:600}.pr small{display:block;font-weight:400;color:var(--mu);font-size:12px}
.chip{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:600;padding:2px 9px;border-radius:999px;border:1px solid var(--line);background:var(--soft);white-space:nowrap}
.chip.running{color:var(--accent-ink);background:var(--accent-soft);border-color:transparent}
.chip.queued{color:var(--tx2)}
.chip.completed{color:var(--ok);background:transparent;border-color:var(--ok)}
.chip.failed{color:var(--bad);background:transparent;border-color:var(--bad)}
.chip .g{font-size:11px}.chip.running .g{display:inline-block;animation:spin 1.2s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
@media (prefers-reduced-motion:reduce){.chip.running .g{animation:none}}
.meter{min-width:150px}.meter .t{font-size:12px;color:var(--tx2);font-variant-numeric:tabular-nums;margin-bottom:3px}
.track{height:8px;border-radius:4px;background:var(--soft);overflow:hidden}
.fill{display:block;height:100%;border-radius:4px;background:var(--accent);transition:width .6s ease}
.mini{display:flex;gap:2px;height:8px;width:130px;border-radius:4px;overflow:hidden;background:var(--soft);margin-bottom:4px}
.mini i{display:block;height:100%}
.num{font-variant-numeric:tabular-nums;color:var(--tx2);white-space:nowrap}
.empty{padding:34px 16px;text-align:center;color:var(--mu)}
.detail{margin-top:18px}
.dgrid{display:grid;grid-template-columns:minmax(240px,320px) 1fr;gap:0}
@media (max-width:860px){.dgrid{grid-template-columns:1fr}}
.side{padding:16px;border-right:1px solid var(--line)}@media (max-width:860px){.side{border-right:0;border-bottom:1px solid var(--line)}}
.main{padding:16px;min-width:0}
.facts{display:grid;grid-template-columns:auto 1fr;gap:4px 12px;font-size:13px;margin:0 0 16px}
.facts dt{color:var(--mu)}.facts dd{margin:0;overflow-wrap:anywhere}
.tl{list-style:none;margin:0;padding:0;position:relative}
.tl li{position:relative;padding:0 0 12px 22px;font-size:13px}
.tl li::before{content:"";position:absolute;left:4px;top:6px;width:9px;height:9px;border-radius:50%;background:var(--accent)}
.tl li::after{content:"";position:absolute;left:8px;top:15px;bottom:-3px;width:1px;background:var(--line)}
.tl li:last-child::after{display:none}
.tl li.now::before{box-shadow:0 0 0 4px var(--accent-soft)}
.tl time{display:block;color:var(--mu);font-size:11.5px}
.note{background:var(--soft);border:1px solid var(--line);border-radius:10px;padding:9px 12px;margin:0 0 12px;font-size:13px}
.note.warn{border-color:var(--med)}
.sumline{display:flex;flex-wrap:wrap;gap:8px 18px;margin:0 0 14px;font-size:13px;color:var(--tx2)}.sumline b{color:var(--tx);font-variant-numeric:tabular-nums}
.fcards{display:grid;gap:10px}
.fc{border:1px solid var(--line);border-left:4px solid var(--line);border-radius:10px;padding:11px 14px;background:var(--raised)}
.fc.critical{border-left-color:var(--crit)}.fc.high{border-left-color:var(--high)}.fc.medium{border-left-color:var(--med)}.fc.low{border-left-color:var(--low)}.fc.info{border-left-color:var(--mu)}
.fh{display:flex;flex-wrap:wrap;gap:6px 10px;align-items:center;justify-content:space-between}
.fh b{font-size:14px}
.sevtag{font-size:11.5px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;white-space:nowrap}
.loc{font:12.5px ui-monospace,Consolas,monospace;color:var(--accent-ink);overflow-wrap:anywhere}
.tags{display:flex;flex-wrap:wrap;gap:6px;margin:6px 0}
.tag{font-size:11.5px;padding:1px 8px;border-radius:6px;background:var(--soft);border:1px solid var(--line);color:var(--tx2)}
.fix{margin:6px 0 0;font-size:13px;color:var(--tx2)}.fix b{color:var(--tx)}
.btn{display:inline-block;font-size:12.5px;font-weight:600;color:var(--accent-ink);background:var(--accent-soft);border-radius:8px;padding:5px 11px;text-decoration:none}
.btn:hover{filter:brightness(.96)}
@media (max-width:760px){
  thead{display:none}tr.run{display:grid;grid-template-columns:1fr auto;gap:4px 10px;padding:10px 14px;border-bottom:1px solid var(--line)}
  tr.run td{border:0;padding:2px 0}tr.run td:first-child{grid-column:1/-1;border-left:0}
  .hide-s{display:none}}
</style>
<header><div class="bar">
  <div class="logo" aria-hidden="true">R</div>
  <div><h1>RepoMap</h1><div class="sub">Pull-request security reviews</div></div>
  <div class="sp"></div>
  <span class="live"><span class="dot off" id="dot"></span><span id="clock">connecting</span></span>
  <button class="tg" id="theme" type="button" aria-label="Toggle light and dark theme">Theme</button>
</div></header>
<div class="wrap">
  <section class="kpis" id="kpis" aria-label="Summary"></section>
  <section class="panel" aria-label="Reviews">
    <div class="ph"><h2>Reviews</h2><span class="sub" id="count"></span></div>
    <table><thead><tr><th>Pull request</th><th>Status</th><th class="hide-s">Stage</th><th>Findings</th><th>Tokens vs budget</th><th class="hide-s">Time</th><th class="hide-s">Started</th></tr></thead><tbody id="runs"></tbody></table>
    <div class="empty" id="none" hidden>No reviews yet. A row appears here the moment a pull request is raised.</div>
  </section>
  <section class="panel detail" id="detail" hidden aria-live="polite"></section>
</div>
<script>
"use strict";
var sel=null,runs=[],lastGood=0;
var STD_PER_CANDIDATE=22600; /* Week-1 measurement of the standard pipeline: tokens per candidate sent to a model */
function stdEst(r){return r.ai_candidates?r.ai_candidates*STD_PER_CANDIDATE:0;}
var SEV=[['critical','Critical','◆'],['high','High','▲'],['medium','Medium','■'],['low','Low','●'],['info','Info','○']];
var SEVCOL={critical:'var(--crit)',high:'var(--high)',medium:'var(--med)',low:'var(--low)',info:'var(--mu)'};
var STAT={queued:['○','Queued'],running:['◐','Running'],completed:['✓','Completed'],failed:['✕','Failed']};
function el(t,text,cls){var e=document.createElement(t);if(text!==undefined&&text!==null)e.textContent=String(text);if(cls)e.className=cls;return e;}
function add(p){for(var i=1;i<arguments.length;i++)if(arguments[i])p.appendChild(arguments[i]);return p;}
function fmtT(t){return t?new Date(t*1000).toLocaleString([], {month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}):'';}
function fmtS(t){return t?new Date(t*1000).toLocaleTimeString():'';}
function dur(r){var s;if(r.finished_at&&r.runtime_seconds)s=Math.round(r.runtime_seconds);else{var a=r.started_at||r.created_at,b=r.finished_at||((r.status==='running'||r.status==='queued')?Date.now()/1000:r.updated_at);s=a&&b?Math.max(0,Math.round(b-a)):0;}
  return s>=60?Math.floor(s/60)+'m '+(s%60)+'s':s+'s';}
function prTitle(r){var p=r.pr||{};return {main:(p.number?'#'+p.number+' ':'')+(p.title||'Untitled'),sub:(r.repo||'local')+(p.author?' · '+p.author:'')+(p.head?' · '+p.head:'')};}
function sevBar(counts,cls){var w=el('div',null,cls),tot=0;SEV.forEach(function(s){tot+=counts[s[0]]||0;});
  SEV.forEach(function(s){var n=counts[s[0]]||0;if(!n)return;var i=el('i');i.style.width=(100*n/tot)+'%';i.style.background=SEVCOL[s[0]];i.title=n+' '+s[1];w.appendChild(i);});return w;}
function legend(counts){var l=el('div',null,'legend');SEV.forEach(function(s){var d=el('span',null,'sec-'+s[0]);d.appendChild(el('span',s[2],'shape'));d.appendChild(document.createTextNode(s[1]+' '));d.appendChild(el('b',counts[s[0]]||0));l.appendChild(d);});return l;}
function chip(status){var s=STAT[status]||['',status],c=el('span',null,'chip '+status);c.appendChild(el('span',s[0],'g'));c.appendChild(document.createTextNode(s[1]));return c;}
function kpi(n,l,cls){var k=el('div',null,'kpi '+(cls||''));k.appendChild(el('div',n,'n'));k.appendChild(el('div',l,'l'));return k;}
function renderStats(s,all){var k=document.getElementById('kpis');k.textContent='';
  var f=s.findings_by_severity,tot=SEV.reduce(function(a,x){return a+(f[x[0]]||0);},0);
  var done=all.filter(function(r){return r.status==='completed'&&r.ai_candidates;}),used=0,std=0;done.forEach(function(r){used+=r.tokens_used||0;std+=stdEst(r);});
  add(k,kpi(s.reviews,'reviews'),kpi(s.running,'running now'),kpi((s.tokens_used||0).toLocaleString(),'hosted tokens spent (optimized)'));
  if(std){var sv0=kpi(Math.round(100*(1-used/std))+'% fewer','tokens than the standard pipeline (estimate)');sv0.appendChild(el('div','about '+std.toLocaleString()+' for the same '+done.reduce(function(a,r){return a+r.ai_candidates;},0)+' candidates','l'));k.appendChild(sv0);}
  var sv=kpi(tot,'findings listed across all reviews','sev');
  if(tot){sv.insertBefore(sevBar(f,'stack'),sv.lastChild);sv.appendChild(legend(f));}
  k.appendChild(sv);}
function renderRuns(){var b=document.getElementById('runs');b.textContent='';document.getElementById('none').hidden=runs.length>0;
  document.getElementById('count').textContent=runs.length?runs.length+(runs.length===1?' review':' reviews'):'';
  runs.forEach(function(r){var tr=el('tr',null,'run'+(r.key===sel?' sel':''));tr.tabIndex=0;tr.setAttribute('role','button');
    var t=prTitle(r),c1=el('td'),pr=el('div',null,'pr');pr.appendChild(document.createTextNode(t.main));pr.appendChild(el('small',t.sub));c1.appendChild(pr);tr.appendChild(c1);
    add(tr,add(el('td'),chip(r.status)));
    tr.appendChild(el('td',r.stage||'',' hide-s'));
    var fc=el('td');if(r.status==='completed'||r.status==='failed'){var bs=(r.counts&&r.counts.by_severity)||{};if(r.finding_count){fc.appendChild(sevBar(bs,'mini'));}
      fc.appendChild(el('span',r.finding_count+' listed','num'));}tr.appendChild(fc);
    var m=el('td',null,'meter'),tt=el('div',(r.tokens_used||0).toLocaleString()+' / '+(r.budget_tokens?r.budget_tokens.toLocaleString():'n/a'),'t'),tk=el('div',null,'track'),fl=el('i',null,'fill');
    fl.style.width=(r.budget_tokens?Math.min(100,100*(r.tokens_used||0)/r.budget_tokens):0)+'%';tk.appendChild(fl);add(m,tt,tk);
    if(r.status==='completed'&&r.ai_candidates)m.appendChild(el('div','standard pipeline: about '+stdEst(r).toLocaleString()+' (est.)','sub'));tr.appendChild(m);
    tr.appendChild(el('td',dur(r),'num hide-s'));tr.appendChild(el('td',fmtT(r.created_at),'num hide-s'));
    function pick(){sel=r.key;renderRuns();loadDetail();}
    tr.onclick=pick;tr.onkeydown=function(e){if(e.key==='Enter'||e.key===' '){e.preventDefault();pick();}};b.appendChild(tr);});}
function loadDetail(){if(!sel)return;fetch('/api/runs/'+encodeURIComponent(sel)).then(function(x){return x.json();}).then(renderDetail).catch(function(){});}
function fact(dl,k,v){if(!v)return;dl.appendChild(el('dt',k));dl.appendChild(el('dd',v));}
function renderDetail(r){var d=document.getElementById('detail');d.textContent='';if(!r||r.error){d.hidden=true;return;}d.hidden=false;
  var t=prTitle(r),p=r.pr||{};
  var ph=el('div',null,'ph'),h=el('h2',t.main);ph.appendChild(h);ph.appendChild(chip(r.status));d.appendChild(ph);
  var g=el('div',null,'dgrid'),side=el('div',null,'side'),main=el('div',null,'main');
  var dl=el('dl',null,'facts');fact(dl,'Repository',r.repo);fact(dl,'Author',p.author);fact(dl,'Branch',p.head?(p.head+(p.base?' → '+p.base:'')):'');fact(dl,'Mode',r.mode==='scanner-only'?'scanners only (no AI)':r.mode==='ai'?'AI-verified':'');
  fact(dl,'Duration',dur(r));fact(dl,'Tokens',(r.tokens_used||0).toLocaleString()+(r.budget_tokens?' of '+r.budget_tokens.toLocaleString():''));
  if(r.status==='completed'&&r.ai_candidates){fact(dl,'Candidates to AI',r.ai_candidates);fact(dl,'Standard pipeline (est.)','about '+stdEst(r).toLocaleString()+' tokens ('+STD_PER_CANDIDATE.toLocaleString()+' each, Week-1 measurement), so '+Math.round(100*(1-(r.tokens_used||0)/stdEst(r)))+'% fewer');}if(r.model_calls)fact(dl,'Model calls',r.model_calls);side.appendChild(dl);
  if(p.url&&/^https:\/\//.test(p.url)){var a=el('a','Open pull request ↗','btn');a.href=p.url;a.rel='noopener noreferrer';a.target='_blank';side.appendChild(a);side.appendChild(document.createTextNode(' '));}
  if(r.has_report){var b=el('a','Full report ↗','btn');b.href='/report/'+encodeURIComponent(r.key);b.target='_blank';b.rel='noopener';side.appendChild(b);}
  side.appendChild(el('div','Timeline','sub')).style.margin='18px 0 8px';
  var ol=el('ol',null,'tl'),ev=r.events||[];ev.forEach(function(e,i){var li=el('li',null,i===ev.length-1&&(r.status==='running'||r.status==='queued')?'now':'');li.appendChild(document.createTextNode(e.stage));li.appendChild(el('time',fmtS(e.t)));ol.appendChild(li);});side.appendChild(ol);
  if(r.error)main.appendChild(el('div','The review failed: '+r.error,'note warn'));
  if(r.scanners_down&&r.scanners_down.length)main.appendChild(el('div','Coverage gap: '+r.scanners_down.join(', ')+' did not run, so what it would have found is not in this review.','note warn'));
  var c=r.counts||{};
  if(r.status==='completed'){var sl=el('div',null,'sumline');[['Confirmed',c.confirmed],['Need review',c.needs_review],['Undecided or unverified',c.undecided],['Refuted (not listed)',c.refuted]].forEach(function(x){var s=el('span',x[0]+' ');s.appendChild(el('b',x[1]||0));sl.appendChild(s);});main.appendChild(sl);}
  var fs=r.findings||[];
  if(fs.length){main.appendChild(legend(c.by_severity||{})).style.marginBottom='12px';var cards=el('div',null,'fcards');
    fs.forEach(function(f){var sv=f.severity||'info',m=SEV.filter(function(s){return s[0]===sv;})[0]||['info','Info','○'];var card=el('div',null,'fc '+sv),hd=el('div',null,'fh');
      hd.appendChild(el('b',f.title||''));var st=el('span',null,'sevtag s-'+sv);st.appendChild(el('span',m[2],'shape'));st.appendChild(document.createTextNode(m[1]));hd.appendChild(st);card.appendChild(hd);
      var loc=(f.file||'')+(f.line_start?':'+f.line_start+(f.line_end&&f.line_end!==f.line_start?'-'+f.line_end:''):'');card.appendChild(el('div',loc,'loc'));
      var tg=el('div',null,'tags'),cf=f.confidence||{};tg.appendChild(el('span','Confidence '+(cf.label||'n/a')+(cf.score!=null?' ('+Number(cf.score).toFixed(2)+')':''),'tag'));
      tg.appendChild(el('span',f.cwe||'CWE n/a','tag'));if(f.owasp)tg.appendChild(el('span',f.owasp,'tag'));tg.appendChild(el('span',String(f.status||'').replace(/_/g,' ').toLowerCase(),'tag'));card.appendChild(tg);
      if(f.remediation){var fx=el('p',null,'fix');fx.appendChild(el('b','How to fix. '));fx.appendChild(document.createTextNode(f.remediation));card.appendChild(fx);}cards.appendChild(card);});main.appendChild(cards);}
  else if(r.status==='completed')main.appendChild(el('div','No finding survived verification.','note'));
  else if(r.status==='running'||r.status==='queued')main.appendChild(el('div','The review is in progress. Findings appear here when it finishes.','note'));
  g.appendChild(side);g.appendChild(main);d.appendChild(g);}
function tick(){fetch('/api/runs').then(function(x){if(x.status===401){document.getElementById('clock').textContent='sign in: /login?token=...';throw 0;}return x.json();}).then(function(j){
  runs=j.runs;lastGood=Date.now();renderStats(j.stats,runs);renderRuns();
  var live=runs.some(function(r){return r.status==='running'||r.status==='queued';});
  document.getElementById('dot').className='dot '+(live?'on':'');document.getElementById('clock').textContent=live?'live, updating':'idle, updated '+new Date().toLocaleTimeString();
  if(!sel&&runs.length){sel=runs[0].key;renderRuns();loadDetail();}
  else if(sel){var r=runs.filter(function(x){return x.key===sel;})[0];if(r&&(r.status==='running'||r.status==='queued'||document.getElementById('detail').hidden))loadDetail();}
  }).catch(function(){document.getElementById('dot').className='dot off';});}
document.getElementById('theme').onclick=function(){var r=document.documentElement,cur=r.getAttribute('data-theme')||(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light');var n=cur==='dark'?'light':'dark';r.setAttribute('data-theme',n);try{localStorage.setItem('rm-theme',n);}catch(e){}};
try{var st=localStorage.getItem('rm-theme');if(st)document.documentElement.setAttribute('data-theme',st);}catch(e){}
tick();setInterval(tick,2500);
</script>
"""
