BASE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{% block title %}HIPAA Audit Prep Tracker{% endblock %}</title>
<style>
:root{--navy:#0b1f33;--navy2:#13324d;--brand:#0f766e;--brand-d:#0b5e57;--brand-s:#e6f4f1;--ink:#0f1b2d;--ink2:#334155;--mute:#64748b;--line:#e2e8f0;--line2:#cbd5e1;--bg:#f3f5f8;--card:#fff;
--hi:#b42318;--hi-s:#fee4e2;--med:#b54708;--med-s:#fef0c7;--ok:#067647;--ok-s:#d1fadf;--prop:#5925dc;--prop-s:#ebe9fe;--neu-s:#eef2f6;
--shadow:0 1px 2px rgba(16,24,40,.05),0 1px 3px rgba(16,24,40,.04);--r:12px}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;font:14.5px/1.55 Inter,"Segoe UI",system-ui,-apple-system,Roboto,"Helvetica Neue",sans-serif;background:var(--bg);color:var(--ink);-webkit-font-smoothing:antialiased}
a{color:var(--brand);text-decoration:none}a:hover{color:var(--brand-d);text-decoration:underline}
h1{font-size:1.65rem;line-height:1.2;font-weight:700;letter-spacing:-.02em;margin:0 0 .35rem}
h2{font-size:1.02rem;font-weight:650;letter-spacing:-.005em;margin:0 0 .6rem}h3{font-size:.95rem;margin:1rem 0 .4rem}
p{margin:.5rem 0}code{font:.85em ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--neu-s);padding:.1rem .35rem;border-radius:5px}
pre{font:.9em ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--neu-s);padding:.8rem 1rem;border-radius:8px;overflow:auto}
.ic{flex:none;vertical-align:-3px}
/* ---- app shell */
.app{display:grid;grid-template-columns:260px 1fr;min-height:100vh}
.side{background:linear-gradient(180deg,var(--navy) 0%,#0a1a2b 100%);color:#b8c7d9;position:sticky;top:0;height:100vh;overflow-y:auto;display:flex;flex-direction:column;padding:18px 12px 14px}
.brand{display:flex;gap:.65rem;align-items:center;padding:4px 10px 18px;color:#fff;font-weight:700;font-size:1.02rem;letter-spacing:-.01em}
.brand .mark{width:34px;height:34px;border-radius:9px;background:linear-gradient(135deg,#14b8a6,#0f766e);display:grid;place-items:center;color:#fff;box-shadow:0 2px 8px rgba(20,184,166,.35)}
.brand small{display:block;font-weight:500;font-size:.72rem;color:#7f93a9;letter-spacing:.02em;margin-top:-2px}
.nav-l{font-size:.68rem;text-transform:uppercase;letter-spacing:.09em;color:#6b8199;font-weight:650;padding:16px 12px 6px}
.nav-i{display:flex;gap:.7rem;align-items:center;padding:8px 12px;border-radius:8px;color:#b8c7d9;font-weight:500;position:relative;margin:1px 0}
.nav-i:hover{background:rgba(255,255,255,.06);color:#fff;text-decoration:none}
.nav-i.on{background:rgba(45,212,191,.12);color:#fff}.nav-i.on:before{content:"";position:absolute;left:-12px;top:7px;bottom:7px;width:3px;border-radius:0 3px 3px 0;background:#2dd4bf}
.nav-i .ic{opacity:.85}.nav-i.on .ic{opacity:1;color:#5eead4}
.side-f{margin-top:auto;padding:14px 12px 0;border-top:1px solid rgba(255,255,255,.08);font-size:.78rem;color:#7f93a9}
.side-f form{display:flex;gap:.5rem;align-items:center;margin-top:.5rem}.side-f label{display:flex;gap:.35rem;align-items:center;margin:0;font-weight:400;font-size:.78rem}
.side-f button{background:transparent;border:1px solid rgba(255,255,255,.2);color:#cbd5e1;border-radius:6px;padding:.2rem .6rem;cursor:pointer;font:inherit;font-size:.78rem}
.side-f input{width:auto}
.col{min-width:0;display:flex;flex-direction:column}
.top{height:62px;background:rgba(255,255,255,.9);backdrop-filter:blur(8px);border-bottom:1px solid var(--line);display:flex;align-items:center;gap:1rem;padding:0 32px;position:sticky;top:0;z-index:5}
.top .pn{font-weight:650;font-size:1rem;letter-spacing:-.01em}.top .sp{flex:1}
.chip-s{display:inline-flex;gap:.35rem;align-items:center;background:var(--brand-s);color:var(--brand-d);border-radius:99px;padding:.15rem .65rem;font-size:.78rem;font-weight:600}
.me{display:flex;gap:.65rem;align-items:center;font-size:.85rem;line-height:1.2}.me b{display:block;font-weight:600}.me div>span{color:var(--mute);font-size:.76rem;text-transform:capitalize}
.av{width:34px;height:34px;border-radius:50%;background:var(--navy2);color:#fff;display:grid;place-items:center;font-weight:650;font-size:.85rem}
.top form{margin:0}.top .out{background:#fff;border:1px solid var(--line2);border-radius:8px;padding:.35rem .7rem;cursor:pointer;color:var(--ink2);font:inherit;font-size:.82rem;display:inline-flex;gap:.4rem;align-items:center}
.top .out:hover{background:var(--neu-s)}
.page{padding:28px 32px 40px;max-width:1180px;width:100%}
.page>h1{margin-bottom:1rem}.page>h1+p,.page>h1+.mute{max-width:760px;margin-top:-.55rem;margin-bottom:1.4rem}
/* ---- surfaces */
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--r);padding:20px 22px;margin-bottom:16px;box-shadow:var(--shadow)}
.card>h2:first-child{margin-top:0}
.grid{display:grid;gap:16px}.g4{grid-template-columns:repeat(4,minmax(0,1fr))}.g2{grid-template-columns:repeat(2,minmax(0,1fr))}.g21{grid-template-columns:minmax(0,1.6fr) minmax(0,1fr)}.g1{margin-bottom:16px}
.kpi{margin:0;display:flex;flex-direction:column;gap:2px;min-height:152px}
.kpi .l{font-size:.74rem;text-transform:uppercase;letter-spacing:.07em;color:var(--mute);font-weight:650}
.kpi .n{font-size:2.35rem;font-weight:700;letter-spacing:-.03em;line-height:1.1;margin-top:.35rem}.kpi .s{color:var(--mute);font-size:.82rem;margin-top:auto}
.ring{position:relative;width:104px;height:104px;margin:.2rem 0}.ring svg{transform:rotate(-90deg)}.ring b{position:absolute;inset:0;display:grid;place-items:center;font-size:1.55rem;font-weight:700;letter-spacing:-.03em}
.kpi.r{flex-direction:row;gap:1rem;align-items:center}.kpi.r .t{display:flex;flex-direction:column;gap:2px;height:100%}
.bar{background:var(--neu-s);border-radius:99px;height:8px;overflow:hidden;margin:.55rem 0}.bar i{display:block;height:100%;background:linear-gradient(90deg,#14b8a6,var(--brand));border-radius:99px}
.callout{display:flex;gap:.8rem;background:#f0f7ff;border:1px solid #cfe3fb;color:#1e3a5f;border-radius:var(--r);padding:14px 16px;margin:14px 0 18px}
.callout.warn{background:#fffaeb;border-color:#fedf89;color:#7a4b06}.callout .ic{margin-top:2px}.callout p{margin:.2rem 0}
.flash{display:flex;gap:.6rem;background:#fffaeb;border:1px solid #fedf89;color:#7a4b06;padding:.7rem 1rem;border-radius:10px;margin-bottom:16px;font-weight:500}
.flash:before{content:"!";flex:none;width:20px;height:20px;border-radius:50%;background:#f79009;color:#fff;font-weight:800;font-size:.8rem;display:grid;place-items:center;margin-top:1px}
/* ---- lists and tables */
table{width:100%;border-collapse:collapse}
th{font-size:.72rem;text-transform:uppercase;letter-spacing:.06em;color:var(--mute);font-weight:650;text-align:left;padding:.55rem .75rem;border-bottom:1px solid var(--line);background:#fafbfc;white-space:nowrap}
td{padding:.7rem .75rem;border-bottom:1px solid #eef1f5;vertical-align:middle}
tbody tr:hover td,table tr:hover td{background:#fafcfd}tr:last-child td{border-bottom:0}
.card>table:first-child{margin:-8px 0}.card:has(>table:first-child){padding:8px 10px}.chk{display:flex;gap:.55rem;align-items:flex-start;font-weight:500;margin:.4rem 0}
.card>table td:first-child{font-weight:600}.empty{text-align:center;padding:2.2rem 1rem;color:var(--mute)}.empty .ic{width:34px;height:34px;opacity:.5;margin-bottom:.4rem}
.act{display:flex;gap:.4rem;align-items:center;flex-wrap:wrap}.act form{margin:0;display:inline-flex;gap:.4rem;align-items:center}
.tools{display:flex;gap:.6rem;align-items:center;margin:.8rem 0 1rem;flex-wrap:wrap}
.frow{display:flex;gap:.9rem;align-items:flex-start;padding:.7rem 0;border-bottom:1px solid #eef1f5}.frow:last-child{border-bottom:0}.frow .ic{margin-top:2px;color:var(--mute)}
.sev{display:flex;gap:.75rem;align-items:center;padding:.7rem .4rem;border-bottom:1px solid #eef1f5;color:var(--ink)}.sev:last-child{border-bottom:0}.sevw{display:flex;align-items:center;border-bottom:1px solid #eef1f5}.sevw:last-child{border:0}.sevw .sev{flex:1;border:0;min-width:0}.sevw form{margin:0;flex:none}.spark{display:block;width:100%;height:54px}.dl{display:flex;gap:.8rem;align-items:center;padding:.6rem .2rem;border-bottom:1px solid #eef1f5;color:var(--ink)}.dl:last-child{border:0}.dl:hover{text-decoration:none;background:#fafcfd}.dl .w{flex:none;width:92px;font-weight:600;font-variant-numeric:tabular-nums}.dl .g{margin-left:auto;font-size:.76rem;color:var(--mute)}.sev:hover{background:#fafcfd;text-decoration:none}
.sev .tag{flex:none;width:70px;justify-content:center;text-transform:uppercase;font-size:.68rem;letter-spacing:.05em}.sev .ar{margin-left:auto;color:var(--line2)}
.step{display:flex;gap:.7rem;align-items:center;padding:.45rem 0}.step .c{width:22px;height:22px;border-radius:50%;border:2px solid var(--line2);display:grid;place-items:center;color:#fff;flex:none}
.step.done .c{background:var(--ok);border-color:var(--ok)}.step.done a{color:var(--mute)}
/* ---- forms */
label{display:block;margin:.85rem 0 .3rem;font-weight:600;font-size:.84rem;color:var(--ink2)}
input,select,textarea{width:100%;padding:.55rem .7rem;border:1px solid var(--line2);border-radius:8px;font:inherit;color:var(--ink);background:#fff;transition:border-color .12s,box-shadow .12s}
input::placeholder,textarea::placeholder{color:#94a3b8}
input:hover,select:hover,textarea:hover{border-color:#94a3b8}
input:focus,select:focus,textarea:focus{outline:0;border-color:var(--brand);box-shadow:0 0 0 3px rgba(15,118,110,.18)}
input[type=checkbox],input[type=radio]{width:auto;accent-color:var(--brand)}textarea{resize:vertical}
.fg{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 18px}.fg .full{grid-column:1/-1}
.btn{display:inline-flex;align-items:center;gap:.45rem;background:var(--brand);color:#fff;border:1px solid var(--brand);border-radius:8px;padding:.5rem 1rem;cursor:pointer;text-decoration:none;font:inherit;font-weight:600;font-size:.88rem;box-shadow:0 1px 2px rgba(16,24,40,.08);transition:background .12s}
.btn:hover{background:var(--brand-d);color:#fff;text-decoration:none}.btn:focus-visible{outline:0;box-shadow:0 0 0 3px rgba(15,118,110,.3)}
.btn.sec{background:#fff;color:var(--ink2);border-color:var(--line2)}.btn.sec:hover{background:var(--neu-s);color:var(--ink)}
.btn.del{background:#fff;color:var(--hi);border-color:#fda29b}.btn.del:hover{background:var(--hi-s);color:var(--hi)}
.btn.sm{padding:.28rem .65rem;font-size:.8rem}
.danger{border-color:#fecdca;background:#fffbfa}
/* ---- chips */
.tag{display:inline-flex;align-items:center;padding:.12rem .6rem;border-radius:99px;font-size:.74rem;font-weight:650;white-space:nowrap;background:var(--neu-s);color:var(--ink2)}
.tag.high{background:var(--hi-s);color:var(--hi)}.tag.med{background:var(--med-s);color:var(--med)}.tag.ok{background:var(--ok-s);color:var(--ok)}.tag.prop{background:var(--prop-s);color:var(--prop)}
/* ---- risk analysis */
.q{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:.6rem 1.4rem;padding:1rem 0;border-top:1px solid #eef1f5}.q:first-of-type{border-top:0}
.q .id{display:inline-block;font:600 .74rem ui-monospace,monospace;background:var(--neu-s);color:var(--ink2);border-radius:5px;padding:.08rem .4rem;margin-right:.35rem}
.q .cite{font-size:.78rem;color:var(--mute);margin-top:.2rem}.q .nt{grid-column:1/-1}.q .nt input{font-size:.88rem;padding:.42rem .65rem}
.seg{display:inline-flex;border:1px solid var(--line2);border-radius:9px;overflow:hidden;align-self:start;background:#fff}
.seg label{margin:0;font-weight:600;font-size:.8rem;color:var(--ink2);cursor:pointer;position:relative}
.seg input{position:absolute;opacity:0;pointer-events:none}.seg span{display:block;padding:.38rem .8rem;border-right:1px solid var(--line)}.seg label:last-child span{border-right:0}
.seg label:hover span{background:var(--neu-s)}
.seg input:focus-visible+span{box-shadow:inset 0 0 0 2px var(--brand)}
.seg .y input:checked+span{background:var(--ok-s);color:var(--ok)}.seg .p input:checked+span{background:var(--med-s);color:var(--med)}
.seg .n input:checked+span{background:var(--hi-s);color:var(--hi)}.seg .a input:checked+span{background:#e2e8f0;color:var(--ink2)}
.savebar{position:sticky;bottom:0;margin:0 -32px -40px;padding:14px 32px;background:rgba(255,255,255,.94);backdrop-filter:blur(8px);border-top:1px solid var(--line);display:flex;gap:1rem;align-items:center;z-index:4}
.gh{display:flex;justify-content:space-between;align-items:baseline;margin-bottom:.2rem}
/* ---- sign in */
.auth{display:grid;grid-template-columns:minmax(340px,42%) 1fr;min-height:100vh}
.auth-side{background:radial-gradient(1200px 500px at -10% -10%,#17506a 0%,transparent 60%),linear-gradient(160deg,var(--navy) 0%,#0a1726 100%);color:#c9d6e4;padding:48px 48px;display:flex;flex-direction:column;gap:2rem}
.auth-side .brand{padding:0}.auth-side h2{color:#fff;font-size:1.9rem;line-height:1.2;letter-spacing:-.02em;font-weight:700;margin:auto 0 0;max-width:420px}
.auth-side ul{list-style:none;padding:0;margin:0 0 auto;display:grid;gap:1.1rem;max-width:420px}
.auth-side li{display:flex;gap:.85rem}.auth-side li .ic{color:#5eead4;margin-top:2px}.auth-side li b{display:block;color:#fff;font-weight:600}.auth-side li span{font-size:.88rem;color:#9fb2c7}
.auth-side small{color:#6b8199}
.auth-main{display:flex;align-items:center;justify-content:center;padding:40px 24px}
.auth-main .page{padding:0;width:100%;max-width:440px}.auth-main .page:has(.wide){max-width:640px}
.auth-main .card{padding:30px 30px;box-shadow:0 10px 30px rgba(16,24,40,.07)}.auth-main h1{font-size:1.5rem}
.auth-main .btn{width:100%;justify-content:center;padding:.65rem 1rem}.auth-main .btn.sec{width:auto}
.hint{color:var(--mute);font-size:.85rem}
.mute{color:var(--mute)}.small{font-size:.83rem}
.disc{font-size:.76rem;color:#8795a8;margin-top:2.4rem;padding-top:1rem;border-top:1px solid var(--line);line-height:1.5;max-width:none}.disc a{color:inherit;text-decoration:underline}
details summary{cursor:pointer;color:var(--brand);font-weight:600;font-size:.85rem}
@media(max-width:1100px){.g4{grid-template-columns:repeat(2,minmax(0,1fr))}.g21{grid-template-columns:1fr}}
@media(max-width:900px){.app{grid-template-columns:196px minmax(0,1fr)}.auth{grid-template-columns:minmax(0,1fr)}.side{padding:14px 8px}.side .brand{padding:0 6px 10px}.side .brand small{display:none}.side-f{display:none}.nav-l{padding:10px 8px 4px}.nav-i{padding:7px 9px;gap:.55rem;font-size:.86rem}.nav-i.on:before{left:-8px}.top{flex-wrap:wrap;height:auto;min-height:62px;padding:8px 16px}.top .me div{display:none}.auth-side{padding:28px}.auth-side h2{margin:0}.top{padding:0 16px}.page{padding:20px 16px}.fg{grid-template-columns:1fr}.q{grid-template-columns:1fr}.savebar{margin:0 -16px -40px;padding:12px 16px}}
@media print{.side,.top,.disc,.noprint,.savebar{display:none!important}.app{display:block}body{background:#fff}.card{border:0;box-shadow:none;break-inside:avoid}.page{padding:0;max-width:none}}
</style></head><body>
{% macro ic(n, s=18) %}<svg class="ic" viewBox="0 0 24 24" width="{{ s }}" height="{{ s }}" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{% if n=='home' %}<path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><path d="M9 22V12h6v10"/>{% elif n=='flag' %}<path d="M5 22V4"/><path d="M5 4h13l-2.5 4L18 12H5"/>{% elif n=='shield' %}<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>{% elif n=='shieldcheck' %}<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/>{% elif n=='file' %}<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M16 13H8"/><path d="M16 17H8"/>{% elif n=='monitor' %}<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8"/><path d="M12 17v4"/>{% elif n=='briefcase' %}<rect x="2" y="7" width="20" height="14" rx="2"/><path d="M16 21V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v16"/>{% elif n=='users' %}<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>{% elif n=='alert' %}<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4"/><path d="M12 17h.01"/>{% elif n=='refresh' %}<path d="M23 4v6h-6"/><path d="M1 20v-6h6"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/>{% elif n=='tasks' %}<path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/>{% elif n=='book' %}<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/>{% elif n=='activity' %}<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>{% elif n=='download' %}<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M7 10l5 5 5-5"/><path d="M12 15V3"/>{% elif n=='database' %}<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/>{% elif n=='user' %}<path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>{% elif n=='logout' %}<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="M16 17l5-5-5-5"/><path d="M21 12H9"/>{% elif n=='lock' %}<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>{% elif n=='check' %}<path d="M20 6L9 17l-5-5"/>{% elif n=='calendar' %}<rect x="3" y="4" width="18" height="18" rx="2"/><path d="M16 2v4M8 2v4M3 10h18"/>{% elif n=='paperclip' %}<path d="M21.4 11.1l-9.2 9.2a6 6 0 0 1-8.5-8.5l9.2-9.2a4 4 0 0 1 5.7 5.7l-9.2 9.2a2 2 0 0 1-2.8-2.8l8.5-8.5"/>{% elif n=='upload' %}<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M17 8l-5-5-5 5"/><path d="M12 3v12"/>{% elif n=='cloud' %}<path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z"/>{% endif %}</svg>{% endmacro %}
{% macro ni(href, label, icon, prefix='') %}<a title="{{ label|striptags }}" class="nav-i{% if request.path==href or (prefix and request.path.startswith(prefix)) %} on{% endif %}" href="{{ href }}">{{ ic(icon) }}<span>{{ label }}</span></a>{% endmacro %}
<div class="{{ 'app' if session.user else 'auth' }}">
{% if session.user %}<aside class="side">
<div class="brand"><span class="mark">{{ ic('shieldcheck', 20) }}</span><div>HIPAA Audit Prep<small>Compliance workspace</small></div></div>
<nav>
<div class="nav-l">Overview</div>{{ ni(url_for('dashboard'), 'Dashboard', 'home') }}{{ ni(url_for('deadlines'), 'Deadlines', 'calendar', '/deadlines') }}{% if session.role!='viewer' %}{{ ni(url_for('start'), 'Get started', 'flag') }}{% endif %}
<div class="nav-l">Assess</div>{{ ni(url_for('risk'), 'Risk analysis', 'shield', '/risk') }}{{ ni(url_for('policies'), 'Policies', 'file', '/policies') }}
<div class="nav-l">Records</div>{% set eic = {'assets':'monitor','baas':'briefcase','workforce':'users','incidents':'alert','drills':'refresh','tasks':'tasks'} %}{% for k,e in entities.items() %}{{ ni(url_for('elist',name=k), e[0], eic.get(k,'file'), '/e/'+k) }}{% endfor %}
<div class="nav-l">Reports</div>{{ ni(url_for('binder'), 'Audit binder', 'book') }}{% if session.role!='viewer' %}{{ ni(url_for('audit_view'), 'Audit log', 'activity') }}{% endif %}
{% if session.role=='admin' %}<div class="nav-l">Administration</div>{{ ni(url_for('users'), 'Users &amp; settings'|safe, 'users') }}{{ ni(url_for('updates'), 'Legal updates', 'download') }}{{ ni(url_for('backup_view'), 'Backup', 'database') }}{% endif %}
</nav>
<div class="side-f">Local-only. Nothing leaves this computer unless you export it.
{% if quittable() and session.role=='admin' %}<form method="post" action="{{ url_for('quit_app') }}"><input type="hidden" name="csrf" value="{{ csrf() }}"><label><input type="checkbox" required> stop for everyone</label><button>Quit</button></form>{% endif %}</div>
</aside>{% else %}<aside class="auth-side">
<div class="brand"><span class="mark">{{ ic('shieldcheck', 20) }}</span><div>HIPAA Audit Prep<small>For dental and small clinics</small></div></div>
<h2>Be ready when the auditor calls.</h2>
<ul><li>{{ ic('lock', 20) }}<div><b>Stays on your computer</b><span>No cloud account. Nothing is sent anywhere.</span></div></li>
<li>{{ ic('shield', 20) }}<div><b>No patient information</b><span>Tracks your safeguards, policies and vendors, never your patients.</span></div></li>
<li>{{ ic('book', 20) }}<div><b>One-click audit binder</b><span>Risk analysis, policies and evidence in a single printable record.</span></div></li></ul>
<small>A self-assessment aid. Not legal advice or a compliance certification.</small></aside>{% endif %}
<div class="{{ 'col' if session.user else 'auth-main' }}">
{% if session.user %}<header class="top"><span class="pn">{{ practice() }}</span><span class="chip-s">{{ ic('check', 14) }} {{ state().name }}</span><span class="sp"></span>
<div class="me"><span class="av">{{ session.user[:1]|upper }}</span><div><b>{{ session.user }}</b><span>{{ session.role }}</span></div></div>
<a class="out" href="{{ url_for('account') }}" title="Password and two-factor sign-in">{{ ic('user', 15) }} Account</a>
<form method="post" action="{{ url_for('logout') }}"><input type="hidden" name="csrf" value="{{ csrf() }}"><button class="out">{{ ic('logout', 15) }} Log out</button></form></header>{% endif %}
<main class="page">{% for m in get_flashed_messages() %}<div class="flash">{{ m }}</div>{% endfor %}{% block body %}{% endblock %}
<p class="disc">Stores compliance records only. Never enter patient names or PHI. This is a self-assessment record-keeping tool. It is not legal advice, creates no attorney-client relationship, does not certify or guarantee HIPAA compliance, and is not endorsed by HHS/OCR (no HIPAA certification exists). Regulatory text last reviewed Dec 2026; confirm current law with qualified counsel. <a href="{{ url_for('terms') }}">License terms</a></p></main>
</div></div></body></html>"""

TEMPLATES = {"base.html": BASE}
def page(name, body):
    TEMPLATES[name] = "{% extends 'base.html' %}{% block body %}" + body + "{% endblock %}"

page("setup.html", """<div class="card wide"><h1>Set up your workspace</h1><p class="hint">Takes about a minute. Everything stays on this computer.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}">
<div class="fg"><div><label>Practice name</label><input name="practice" required></div><div><label>Your full name</label><input name="your_name" required autocomplete="name"></div></div>
<details class="small" style="margin-top:.8rem"><summary>Security and Privacy Officials (optional: defaults to you)</summary><div class="fg"><div><label>Security Official</label><input name="security_officer" placeholder="Same as you"></div><div><label>Privacy Official</label><input name="privacy_officer" placeholder="Same as you"></div></div></details>
<label>State where the practice operates</label><select name="state">{% for k,s in states.items() %}<option value="{{ k }}" {% if k=='WA' %}selected{% endif %}>{{ s.name }}</option>{% endfor %}</select><p class="small mute">Applies that state's stricter rules on top of HIPAA. Changeable later by an admin.</p>
<h2 style="margin-top:1.4rem">Administrator account</h2>
<label>Username</label><input name="username" required autocomplete="username">
<div class="fg"><div><label>Password</label><input type="password" name="password" required autocomplete="new-password"></div><div><label>Confirm password</label><input type="password" name="confirm" required autocomplete="new-password"></div></div><p class="small mute">12+ characters, mixed case, at least one digit.</p>
<label style="display:flex;gap:.6rem;font-weight:400;margin-top:1rem"><input type="checkbox" name="ack" value="1" required style="margin-top:.25rem"><span>I understand this tool is a self-assessment aid, not legal advice or a compliance certification; I will not enter patient PHI; and my practice is solely responsible for its HIPAA compliance and for having policies reviewed by qualified counsel. I have read the <a href="{{ url_for('terms') }}" target="_blank">license terms</a> and agree to them.</span></label><p style="margin-top:1.2rem"><button class="btn">Create account</button></p></form></div>""")

page("login.html", """<div class="card"><h1>Welcome back</h1><p class="hint">Sign in to your practice workspace.</p><form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}">
<label>Username</label><input name="username" required autofocus autocomplete="username"><label>Password</label><input type="password" name="password" required autocomplete="current-password">
<p style="margin-top:1.3rem"><button class="btn">Sign in</button></p></form></div>""")

page("dashboard.html", """{% set hi = findings|selectattr(0,'equalto','high')|list|length %}{% set md = findings|length - hi %}{% set done = steps|selectattr(1)|list|length %}
{% set col = '#067647' if score>=80 else ('#b54708' if score>=50 else '#b42318') %}
<h1>Audit readiness</h1><p class="mute">Where {{ practice() }} stands today, and what an auditor would look at first.</p>
{% if review %}<div class="callout warn">{{ ic('alert', 20) }}<div><strong>Legal content update to review</strong><p>{{ review }}</p><p class="small">Read the changed items (Risk analysis, the Incident and Privacy policies, and the state notes below), update your adopted policies if needed, then record the review.</p>
<form method="post" action="{{ url_for('updates_reviewed') }}"><input type="hidden" name="csrf" value="{{ csrf() }}"><button class="btn sm">I reviewed these changes</button></form></div></div>{% endif %}
<div class="grid g4 g1">
<div class="card kpi r"><div class="ring"><svg width="104" height="104" viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" fill="none" stroke="#eef2f6" stroke-width="11"/><circle cx="60" cy="60" r="52" fill="none" stroke="{{ col }}" stroke-width="11" stroke-linecap="round" stroke-dasharray="{{ (score*3.2673)|round(1) }} 400"/></svg><b>{{ score }}%</b></div>
<div class="t"><span class="l">Readiness score</span><span class="s" style="margin-top:.3rem">Self-assessed. Not a compliance determination.</span></div></div>
<div class="card kpi"><span class="l">Open findings</span><span class="n">{{ findings|length }}</span><span class="s"><span class="tag high">{{ hi }} high</span> <span class="tag med">{{ md }} medium</span></span></div>
<div class="card kpi"><span class="l">Setup progress</span><span class="n">{{ done }}<span style="font-size:1.1rem;color:var(--mute);font-weight:600"> / {{ steps|length }}</span></span><div class="bar"><i style="width:{{ (done * 100 / steps|length)|round if steps else 0 }}%"></i></div><span class="s">{% if done==steps|length %}Setup complete{% else %}<a href="{{ url_for('start') }}">Continue setup</a>{% endif %}</span></div>
<div class="card kpi"><span class="l">Legal content</span><span class="n" style="font-size:1.6rem">v{{ cver }}</span><span class="s"><span class="tag prop">2027-ready</span> {{ nprop }} of {{ nq }} questions track the proposed HHS rule (not yet final).</span></div>
</div>
<div class="grid g21">
<div><div class="card"><h2>Items to review before an audit</h2>{% if not findings %}<p class="mute">Nothing outstanding.</p>{% endif %}
{% for sev,msg,link in findings %}<div class="sevw"><a class="sev" href="{{ link }}"><span class="tag {{ sev }}">{{ sev }}</span><span>{{ msg }}</span><span class="ar">&rsaquo;</span></a>{% if session.role!='viewer' and msg|length<=190 %}<form method="post" action="{{ url_for('finding_task') }}"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="msg" value="{{ msg }}"><button class="btn sec sm" title="Turn this into a remediation task">+ Task</button></form>{% endif %}</div>{% endfor %}</div></div>
<div>
<div class="card"><h2>Coming up</h2>{% if not soon %}<p class="mute">Nothing due in the next 30 days.</p>{% endif %}
{% for due,label,url,grp in soon %}<a class="dl" href="{{ url }}"><span class="w">{% if due<t %}<span class="tag high">overdue</span>{% else %}{{ due.strftime('%b %d') }}{% endif %}</span><span>{{ label }}</span></a>{% endfor %}
<p class="small" style="margin:.8rem 0 0"><a href="{{ url_for('deadlines') }}">All deadlines</a> &middot; <a href="{{ url_for('deadlines_ics') }}">Add to my calendar (.ics)</a></p></div>
<div class="card"><h2>Score history</h2>{% if hist|length<2 %}<p class="mute small">A trend line appears after your second visit on a different day.</p>{% else %}
{% set n = hist|length %}<svg class="spark" viewBox="0 0 200 54" preserveAspectRatio="none" role="img" aria-label="Readiness score over time"><polyline fill="none" stroke="#0f766e" stroke-width="2" vector-effect="non-scaling-stroke" points="{% for h in hist %}{{ (loop.index0*200/(n-1))|round(1) }},{{ (50-h.score*0.46)|round(1) }} {% endfor %}"/></svg>
<p class="small mute" style="margin:.4rem 0 0">{{ hist[0].day }} to {{ hist[-1].day }}{% if prev %} &middot; {% set dlt = score-prev.score %}<b>{{ '+' if dlt>0 else '' }}{{ dlt }} pts</b> since {{ prev.day }}{% endif %}</p>{% endif %}</div>
{% if steps and done != steps|length %}<div class="card"><h2>Getting started</h2>{% for label,d,note,link in steps %}<div class="step{% if d %} done{% endif %}"><span class="c">{% if d %}{{ ic('check', 13) }}{% endif %}</span><a href="{{ link }}">{{ label }}</a><span class="small mute">{{ note }}</span></div>{% endfor %}</div>{% endif %}
{% if state().sources %}<div class="card"><h2>{{ state().name }} module</h2><p class="small mute">Content v{{ cver }}, checked {{ state().verified_on }} against the sources below. Secondary summaries were used for some points.</p>
<details><summary>Confirm with counsel ({{ state().verify|length }})</summary><ul class="small">{% for v in state().verify %}<li>{{ v }}</li>{% endfor %}</ul></details>
<p class="small" style="margin-bottom:0">{% for l,u in state().sources %}<a href="{{ u }}" rel="noreferrer noopener" target="_blank">{{ l }}</a>{% if not loop.last %} &middot; {% endif %}{% endfor %}</p></div>
{% else %}<div class="card"><span class="tag med">no state module</span><p class="small">Only federal HIPAA rules are applied. Choose a state under Users &amp; settings.</p></div>{% endif %}</div></div>""")

page("risk.html", """{% set ns = namespace(a=0,t=0) %}{% for s,qs in groups %}{% for q in qs %}{% set ns.t = ns.t+1 %}{% if ans.get(q[0],('',''))[0] %}{% set ns.a = ns.a+1 %}{% endif %}{% endfor %}{% endfor %}
<h1>Security risk analysis</h1><p class="mute">Answer each item honestly. "No" and "Partial" on high-impact items become findings. <span class="tag prop">2027-ready</span> marks items the proposed rule would require.</p>
<div class="card"><div class="gh"><strong>{{ n_done }} of {{ n_all }} answered</strong>{% if first %}<span class="small">Showing the {{ ns.t }} highest-impact of {{ n_all }} questions. <a href="{{ url_for('risk') }}">Show all</a></span>{% else %}<a class="small" href="{{ url_for('risk', first=1) }}">Start with the most important only</a>{% endif %}</div><div class="bar"><i style="width:{{ (n_done*100/n_all)|round if n_all else 0 }}%"></i></div></div>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}">
{% for s,qs in groups %}<div class="card"><h2>{% if s=='State' %}{{ state().name }} requirements{% else %}{{ s }} safeguards{% endif %}</h2>{% for q in qs %}{% set a = ans.get(q[0], ('','')) %}
<div class="q" id="{{ q[0] }}"><div><span class="id">{{ q[0] }}</span>{{ q[3] }} {% if q[5] %}<span class="tag prop">2027-ready</span>{% endif %}<div class="cite">{% if not q[2].startswith('NPRM') %}45 CFR {% endif %}{{ q[2] }} &middot; impact {{ q[4] }}/3</div></div>
<div class="seg">{% for o,c in [('Yes','y'),('Partial','p'),('No','n'),('N/A','a')] %}<label class="{{ c }}"><input type="radio" name="s_{{ q[0] }}" value="{{ o }}" {% if a[0]==o %}checked{% endif %} {% if session.role=='viewer' %}disabled{% endif %}><span>{{ o }}</span></label>{% endfor %}</div>
<div class="nt"><input name="n_{{ q[0] }}" value="{{ a[1] }}" placeholder="Evidence or notes (no PHI)" maxlength="2000"></div></div>{% endfor %}</div>{% endfor %}
{% if session.role!='viewer' %}<div class="savebar"><button class="btn">Save answers</button><span class="small mute">{{ ns.a }} of {{ ns.t }} answered. Answers are saved only when you press Save.</span></div>{% endif %}</form>""")

page("policies.html", """<h1>Policies &amp; procedures</h1><div class="callout">{{ ic('alert', 20) }}<div><strong>Drafting notes</strong><br> Templates are generic starting points, not legal advice. Items in [brackets] are commitments your practice chooses; an auditor measures you against what your policy says, so edit each to match what you actually do. A policy cannot be adopted while brackets remain. State law may impose stricter rules. Templates are starting points. Review with your attorney/consultant, adapt, then adopt.</div></div>
{% if session.role!='viewer' %}<form method="post" action="{{ url_for('adopt_all') }}" class="card"><input type="hidden" name="csrf" value="{{ csrf() }}"><strong>Fast start:</strong> adopt every policy not yet adopted, using the suggested values in [brackets].
<label style="display:flex;gap:.5rem;font-weight:400"><input type="checkbox" name="attest" value="1" style="width:auto"> I understand these are generic templates. I will read each policy and change anything that is not what our practice actually does, because an auditor measures us against our own policies.</label><p><button class="btn">Adopt all with suggested values</button></p></form>{% endif %}
<div class="card"><table><tr><th>Policy</th><th>Rule</th><th>Status</th></tr>{% for k,p in policies.items() %}{% set a = adopted.get(k) %}
<tr><td><a href="{{ url_for('policy',key=k) }}">{{ p[0] }}</a></td><td class="small">45 CFR {{ p[1] }}</td>
<td>{% if a and a.adopted_on %}<span class="tag ok">adopted {{ a.reviewed_on or a.adopted_on }}</span>{% else %}<span class="tag med">draft</span>{% endif %}</td></tr>{% endfor %}</table></div>""")

page("policy.html", """<h1>{{ p[0] }}</h1><div class="small mute">45 CFR {{ p[1] }}{% if meta and meta.adopted_on %} - adopted {{ meta.adopted_on }} by {{ meta.approved_by }}{% endif %}</div>
<form method="post" class="card"><input type="hidden" name="csrf" value="{{ csrf() }}"><textarea name="body" rows="18" {% if session.role=='viewer' %}readonly{% endif %}>{{ body }}</textarea>
{% if session.role!='viewer' %}<p><label style="display:inline"><input type="checkbox" name="adopt" style="width:auto"> Adopt / re-approve this policy today</label></p>
<button class="btn">Save</button> {% endif %}<a class="btn sec" href="{{ url_for('policies') }}">Back</a></form>
{% if addendum %}<div class="card"><strong>{{ state().name }} requirements (automatic, not editable)</strong><p>{{ addendum }}</p><p class="small mute">Appears in the audit binder after this policy. Confirm with counsel.</p></div>{% endif %}""")

page("list.html", """<h1>{{ title }}</h1>
<div class="tools">{% if session.role!='viewer' %}<a class="btn" href="{{ url_for('eform',name=name) }}">+ Add</a>{% if importable %}<a class="btn sec" href="{{ url_for('import_csv',name=name) }}">{{ ic('upload',15) }} Import CSV</a>{% endif %}{% endif %}<span class="small mute">{{ rows|length }} record{{ '' if rows|length==1 else 's' }}</span></div>
<div class="card"><table><thead><tr>{% for f in fields %}<th>{{ f[1] }}</th>{% endfor %}<th></th></tr></thead><tbody>
{% for r in rows %}<tr>{% for f in fields %}{% set v = r[f[0]] %}<td>{% if f[2]=='select' and v and f[0] in ['encrypted','status','result','assessment'] %}{% set cls = 'ok' if v in ['Yes','Pass','Closed','Done','Low probability of compromise'] else ('high' if v in ['No','Fail','Breach - notification required'] else ('med' if v in ['Open','In progress','Not yet assessed'] else '')) %}<span class="tag {{ cls }}">{{ v }}</span>{% else %}{{ v }}{% endif %}</td>{% endfor %}<td class="noprint" style="text-align:right">{% if session.role!='viewer' %}<a class="btn sec sm" href="{{ url_for('eform',name=name,rid=r.id) }}">Edit</a>{% endif %}</td></tr>
{% else %}<tr><td colspan="{{ fields|length+1 }}"><div class="empty">{{ ic('file', 34) }}<div>Nothing recorded yet.</div></div></td></tr>{% endfor %}</tbody></table></div>""")

page("form.html", """<h1>{{ title }}</h1><p class="mute">Do not enter patient names or other PHI.</p><form method="post" class="card"><input type="hidden" name="csrf" value="{{ csrf() }}"><div class="fg">
{% for f,label,t,opts in fields %}<div{% if t=='area' %} class="full"{% endif %}><label>{{ label }}</label>
{% if t=='select' %}<select name="{{ f }}"><option value=""></option>{% for o in opts %}<option {% if row.get(f)==o %}selected{% endif %}>{{ o }}</option>{% endfor %}</select>
{% elif t=='area' %}<textarea name="{{ f }}" rows="4">{{ row.get(f,'') }}</textarea>
{% elif t=='date' %}<input type="date" name="{{ f }}" value="{{ row.get(f,'') }}">
{% elif t=='int' %}<input name="{{ f }}" inputmode="numeric" value="{{ row.get(f,'') }}">
{% else %}<input name="{{ f }}" value="{{ row.get(f,'') }}">{% endif %}</div>{% endfor %}</div>
<p class="act" style="margin-top:1.4rem"><button class="btn">Save</button> <a class="btn sec" href="{{ url_for('elist',name=name) }}">Cancel</a></p></form>
{% if row.get('id') %}<div class="card" id="evidence"><h2>{{ ic('paperclip',18) }} Evidence</h2>
{% set files = evidence_list(name,row.id) %}{% if not files %}<p class="mute small">No files attached. Attach proof an auditor may ask for: a signed BAA, a training certificate, a settings screenshot.</p>{% endif %}
{% for e in files %}<div class="dl"><a href="{{ url_for('evidence_get',eid=e.id) }}">{{ e.filename }}</a><span class="g">{{ (e.size/1024)|round(1) }} KB &middot; {{ e.uploaded }} &middot; {{ e.uploader }}</span>{% if session.role=='admin' %}<form method="post" action="{{ url_for('evidence_delete',eid=e.id) }}" style="margin:0"><input type="hidden" name="csrf" value="{{ csrf() }}"><label class="small" style="display:inline;font-weight:400;margin:0"><input type="checkbox" required> sure</label> <button class="btn del sm">Remove</button></form>{% endif %}</div>{% endfor %}
{% if session.role!='viewer' %}<form method="post" enctype="multipart/form-data" action="{{ url_for('evidence_upload',name=name,rid=row.id) }}" class="act" style="margin-top:.8rem"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="file" name="file" accept=".pdf,.png,.jpg,.jpeg,.txt,.csv" required style="flex:1"><button class="btn sec">Attach</button></form>
<p class="small mute" style="margin:.5rem 0 0">PDF, PNG, JPG, TXT or CSV, up to 5 MB. Stored encrypted and included in your backups. <strong>Never attach patient records.</strong></p>{% endif %}</div>
<form method="post" class="card danger act" action="{{ url_for('edelete',name=name,rid=row.id) }}"><input type="hidden" name="csrf" value="{{ csrf() }}"><span class="small" style="flex:1"><strong>Delete this record</strong><br><span class="mute">This is logged and cannot be undone.</span></span><label class="small" style="display:inline;font-weight:400;margin:0"><input type="checkbox" required> I'm sure</label> <button class="btn del">Delete</button></form>{% endif %}""")

page("audit.html", """<h1>Audit log</h1><div class="card">{% if ok %}<span class="tag ok">chain verified</span> No tampering detected.{% else %}<span class="tag high">TAMPERING DETECTED</span> chain broken at entry {{ bad }}.{% endif %}</div>
<div class="card"><strong>Integrity anchor</strong> <code style="word-break:break-all">{{ anchor }}</code>
<p class="small mute">The log is protected by a secret key, but anyone who copies this whole computer's data folder could still rewrite it. Save this value somewhere outside this computer (print it, email it to yourself, put it in your password manager) at least monthly and whenever you export the binder. Later, paste an old value here to prove that nothing before it was changed or removed.</p>
<form method="post" action="{{ url_for('audit_anchor') }}"><input type="hidden" name="csrf" value="{{ csrf() }}"><input name="anchor" placeholder="123:abcdef... (a value you saved earlier)" style="max-width:640px"> <button class="btn sec">Check</button></form></div>
<div class="card"><table><tr><th>Time (UTC)</th><th>User</th><th>Action</th><th>Detail</th></tr>{% for r in rows %}<tr><td>{{ r.ts }}</td><td>{{ r.user }}</td><td>{{ r.action }}</td><td>{{ r.detail }}</td></tr>{% endfor %}</table></div>""")

page("users.html", """<h1>Users &amp; settings</h1><p class="mute">Practice details, sign-in security and who can use this workspace.</p>
<div class="card"><h2>Practice</h2><form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="settings">
<div class="fg"><div><label>Practice name</label><input name="practice" value="{{ s.practice }}"></div><div><label>State</label><select name="state">{% for k,x in states.items() %}<option value="{{ k }}" {% if k==s.state %}selected{% endif %}>{{ x.name }}</option>{% endfor %}</select></div>
<div><label>Security Official</label><input name="security_officer" value="{{ s.security_officer }}"></div><div><label>Privacy Official</label><input name="privacy_officer" value="{{ s.privacy_officer }}"></div></div>
<p style="margin-top:1.2rem"><button class="btn">Save changes</button></p></form></div>
<div class="card"><h2>Two-factor sign-in</h2><form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="require_mfa"><label class="chk"><input type="checkbox" name="on" value="1" {% if require_mfa %}checked{% endif %}><span>Require everyone to use an authenticator app (recommended)</span></label><p><button class="btn sec">Save</button></p></form></div>
<div class="card"><h2 style="padding:12px 12px 0">Accounts</h2><table><thead><tr><th>User</th><th>Role</th><th>Two-factor</th><th>Actions</th></tr></thead><tbody>{% for u in users %}<tr><td><strong>{{ u.username }}</strong></td><td style="text-transform:capitalize">{{ u.role }}</td><td>{% if u.mfa %}<span class="tag ok">on</span>{% else %}<span class="tag med">off</span>{% endif %}</td><td><div class="act">
<form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="unlock"><input type="hidden" name="username" value="{{ u.username }}"><button class="btn sec sm">Unlock</button></form>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="reset_pw"><input type="hidden" name="username" value="{{ u.username }}"><input type="password" name="password" placeholder="Temporary password" style="width:170px;padding:.3rem .55rem" autocomplete="new-password"><button class="btn sec sm">Reset password</button></form>
{% if u.mfa %}<form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="reset_mfa"><input type="hidden" name="username" value="{{ u.username }}"><button class="btn sec sm">Reset 2FA</button></form>{% endif %}
{% if u.username!=session.user %}<form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="delete"><input type="hidden" name="username" value="{{ u.username }}"><label class="small" style="display:inline;font-weight:400;margin:0"><input type="checkbox" required> sure</label> <button class="btn del sm">Remove</button></form>{% endif %}</div></td></tr>{% endfor %}</tbody></table></div>
<div class="card"><h2>Add user</h2><form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="add">
<div class="fg"><div><label>Username</label><input name="username" required></div><div><label>Role (viewer = read-only)</label><select name="role">{% for r in roles %}<option>{{ r }}</option>{% endfor %}</select></div>
<div class="full"><label>Temporary password</label><input type="password" name="password" required autocomplete="new-password"></div></div><p style="margin-top:1.2rem"><button class="btn">Add user</button></p></form></div>""")

page("binder.html", """<p class="mute small"><strong>Notice:</strong> This binder is a self-prepared record of the practice's own assessments and documents. It is not an attestation, audit opinion or legal conclusion by the software provider. Do not alter or backdate records; every change is logged.</p><p class="noprint">Use your browser's <strong>Print &rarr; Save as PDF</strong> to produce the audit binder.</p>
<h1>{{ practice() }} - HIPAA compliance evidence binder</h1><p class="small">Jurisdiction module: {{ state().name }}{% if state().verified_on %} (checked {{ state().verified_on }}; items needing counsel confirmation: {% for v in state().verify %}({{ loop.index }}) {{ v }} {% endfor %}){% endif %}</p><p class="mute">Generated {{ generated }}. Legal content version {{ cver }} (released {{ crel }}). Readiness score {{ score }}%. Audit log: {{ audit_n }} entries, integrity {{ 'verified' if audit_ok else 'FAILED' }}.</p>
<div class="card"><h2>1. Open findings</h2>{% for sev,msg,l in findings %}<div>[{{ sev }}] {{ msg }}</div>{% else %}None.{% endfor %}</div>
<div class="card"><h2>2. Security risk analysis</h2>{% for s,qs in groups %}<h3>{{ s }}</h3><table>{% for q in qs %}{% set a = ans.get(q[0], ('Unanswered','','')) %}
<tr><td>{{ q[0] }}</td><td>{{ q[3] }}<div class="small mute">45 CFR {{ q[2] }}{% if a[1] %} - {{ a[1] }}{% endif %}</div></td><td>{{ a[0] }}<div class="small mute">{{ a[2] }}</div></td></tr>{% endfor %}</table>{% endfor %}</div>
<div class="card"><h2>3. Policies</h2>{% for k,title,cite,body,meta in pol %}<h3>{{ title }}</h3><div class="small mute">45 CFR {{ cite }} - {% if meta and meta.adopted_on %}adopted {{ meta.adopted_on }} by {{ meta.approved_by }}{% else %}NOT ADOPTED{% endif %}</div><pre style="white-space:pre-wrap;font:inherit">{{ body }}</pre>{% endfor %}</div>
{% for n,rows in data.items() %}<div class="card"><h2>{{ loop.index + 3 }}. {{ entities[n][0] }}</h2><table><tr>{% for f in entities[n][1] %}<th>{{ f[1] }}</th>{% endfor %}</tr>
{% for r in rows %}<tr>{% for f in entities[n][1] %}<td>{{ r[f[0]] }}</td>{% endfor %}</tr>{% else %}<tr><td class="mute">None recorded.</td></tr>{% endfor %}</table></div>{% endfor %}""")

page("terms.html", """<h1>License terms</h1><div class="card"><pre style="white-space:pre-wrap;font:inherit">{{ text }}</pre></div>""")

page("updates.html", """<h1>Legal content updates</h1>
<div class="card"><p><strong>Installed content version {{ c.version }}</strong> (released {{ c.released }}, {{ age }} days ago){% if age > 365 %} <span class="tag med">over 12 months old</span>{% else %} <span class="tag ok">current</span>{% endif %}</p>
<p class="small mute">State and federal rules change. Vendor-issued, digitally signed update files replace the legal content (state modules, and when HIPAA changes, the questions and policy templates). Your own records and edited policies are never touched. Updates never send your data anywhere.</p>
{% if not key_ok %}<p><span class="tag high">updates disabled</span> No vendor update key is installed on this copy.</p>{% endif %}</div>
{% if info %}<div class="card"><h2>Review before installing: version {{ info.p.version }}</h2><p class="small mute">Released {{ info.p.released }}. Signature verified.</p>
{% if info.mine %}<p><span class="tag high">affects your state</span></p>{% endif %}
<h3>Release notes</h3><ul>{% for n in info.p.notes %}<li>{{ n }}</li>{% endfor %}</ul>
<h3>What changes on this computer</h3><ul>{% for c in info.changes %}<li>{{ c }}</li>{% else %}<li>No rule changes (re-verification only).</li>{% endfor %}</ul>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="apply"><button class="btn">Install update</button> <a class="btn sec" href="{{ url_for('updates') }}">Cancel</a></form></div>{% endif %}
{% if key_ok %}<div class="card"><h2>Install an update file</h2><form method="post" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="upload">
<input type="file" name="pack" accept=".hapack,application/json" required><p><button class="btn">Verify file</button></p></form></div>
<div class="card"><h2>Check for updates online (optional, off by default)</h2><p class="small mute">When you press Check, this computer makes one plain HTTPS download from the address below. No practice data or identifiers are sent; the host can see this network's IP address. Leave blank to stay fully offline.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="url"><label>Update address (https://...)</label><input name="update_url" value="{{ url }}"><p><button class="btn sec">Save address</button></p></form>
{% if url %}<form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="check"><button class="btn">Check now</button></form>{% endif %}</div>{% endif %}""")

page("start.html", """<h1>Get started</h1><p class="mute">Three quick lists build most of your records. Everything can be edited later. Do not type patient names.</p>
<div class="card"><h2>Progress</h2>{% for label,done,note,link in steps %}<div class="step{% if done %} done{% endif %}"><span class="c">{% if done %}{{ ic('check', 13) }}{% endif %}</span><a href="{{ link }}">{{ label }}</a><span class="small mute">{{ note }}</span></div>{% endfor %}</div>
<div class="card" id="staff"><h2>1. Your team</h2><p class="small mute">One person per line, as <em>Name, Role</em>. Include everyone who can see patient information, including part-time and contractors.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="staff"><textarea name="staff" rows="6" placeholder="Pat Lee, Dentist&#10;Sam Cruz, Hygienist&#10;Jo Park, Front desk"></textarea><p><button class="btn">Add team</button></p></form></div>
<div class="card" id="vendors"><h2>2. Vendors that touch patient information</h2><p class="small mute">Tick what you use. Each needs a signed Business Associate Agreement, and you can rename them to the real company afterward.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="vendors">{% for v in vendors %}<label style="font-weight:400;margin:.2rem 0"><input type="checkbox" name="v" value="{{ v }}" style="width:auto"> {{ v }}</label>{% endfor %}
<label>Others (one per line)</label><textarea name="custom" rows="2"></textarea><p><button class="btn">Add vendors</button></p></form></div>
<div class="card" id="devices"><h2>3. Devices and places patient information lives</h2><p class="small mute">How many of each? (Leave blank for none.)</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="devices"><div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:.4rem">{% for d in devices %}<label style="font-weight:400">{{ d }} <input name="n_{{ d }}" inputmode="numeric" style="width:70px;display:inline-block"></label>{% endfor %}</div><p><button class="btn">Add devices</button></p></form></div>
<div class="card"><h2>Then</h2><ol><li><a href="{{ url_for('risk', first=1) }}">Answer the most important risk questions</a></li><li><a href="{{ url_for('policies') }}">Adopt your policies</a> (fast start available)</li><li>Open the dashboard: it lists what an auditor would look at first</li></ol></div>""")

page("login_mfa.html", """<div class="card"><h1>Two-step verification</h1><p class="hint">Enter the 6-digit code from your authenticator app, or one of your recovery codes.</p><form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}">
<label>Code</label><input name="code" required autofocus autocomplete="one-time-code" inputmode="numeric" maxlength="20"><p style="margin-top:1.3rem" class="act"><button class="btn">Verify</button></p><p><a href="{{ url_for('login') }}">Back to sign in</a></p></form></div>""")

page("account.html", """<h1>Your account</h1><p class="mute">Signed in as <strong>{{ session.user }}</strong> ({{ session.role }}).</p>
{% if forced %}<div class="flash">An administrator reset your password. Choose a new one to continue.</div>{% endif %}
<div class="card"><h2>Change password</h2><form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}">
<label>Current password</label><input type="password" name="current" required autocomplete="current-password"><label>New password (12+ characters, mixed case, a digit)</label><input type="password" name="new" required autocomplete="new-password">
<label>Confirm new password</label><input type="password" name="confirm" required autocomplete="new-password"><p><button class="btn">Change password</button></p></form></div>
{% if fp %}<div class="card"><h2>This server's certificate fingerprint</h2><p class="small mute">Browsers warn about the built-in certificate. When staff see the warning, they should confirm this value matches the one their browser shows before continuing. For production, install your own certificate (tls.crt and tls.key in the data folder) to remove the warning.</p><code style="word-break:break-all">{{ fp }}</code></div>{% endif %}
<div class="card"><h2>Two-factor sign-in</h2>{% if mfa %}<span class="tag ok">on</span>{% else %}<span class="tag med">off</span>{% endif %} <a class="btn sec" href="{{ url_for('account_mfa') }}">{% if mfa %}Manage{% else %}Set up{% endif %}</a></div>""")

page("mfa.html", """<h1>Two-factor sign-in</h1>
{% if codes %}<div class="card" style="border-color:#f5c26b;background:#fffaf0"><h2>Save your recovery codes now</h2><p>Each works once if you lose your phone. They are shown only this one time. Store them somewhere safe and separate (a password manager or a printout in a locked drawer).</p>
<pre style="font-size:1.1rem">{% for c in codes %}{{ c }}
{% endfor %}</pre></div>{% endif %}
{% if enrolled %}<div class="card"><span class="tag ok">on</span> Your account asks for an authenticator code at sign-in.
<form method="post" style="margin-top:1rem"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="disable"><label>To turn it off, enter your password</label><input type="password" name="password" autocomplete="current-password"><label>and a current code</label><input name="code" inputmode="numeric" maxlength="6"><p><button class="btn del">Turn off</button></p></form></div>
{% else %}<div class="card"><p>1. Install any authenticator app (Microsoft Authenticator, Google Authenticator, Authy, 1Password...). 2. Choose "add account" and enter this key by hand:</p>
<p><code style="font-size:1.15rem;word-break:break-all;user-select:all">{{ secret }}</code></p><p class="small mute">Type of key: time-based. Or use this address if your app asks for one: <code style="word-break:break-all">{{ uri }}</code></p>
<p>3. Enter the 6-digit code it shows:</p><form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="confirm"><input name="code" inputmode="numeric" maxlength="6" required style="max-width:160px"><p><button class="btn">Turn on</button></p></form></div>{% endif %}""")

page("backup.html", """<h1>Backup</h1>
<div class="card"><p>Makes one encrypted file containing your records <strong>and the encryption keys</strong>, protected by a passphrase you choose now. Without a backup, losing this computer (or its key store) means losing the data. Store the file somewhere other than this computer, and keep the passphrase separate from it.</p>
<p>Last backup: <strong>{{ last or 'never' }}</strong>. Keys are stored in: <strong>{{ 'the operating system key store' if mode=='os-keyring' else 'a file in the data folder (weaker; use full-disk encryption)' }}</strong>.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><label>Your password</label><input type="password" name="password" required autocomplete="current-password">
<label>Backup passphrase (12+ characters)</label><input type="password" name="passphrase" required minlength="12" autocomplete="new-password"><label>Repeat passphrase</label><input type="password" name="confirm" required autocomplete="new-password">
<p><button class="btn">Download encrypted backup</button></p></form></div>
<div class="card"><h2>Restoring</h2><p class="small">Restoring is done with the program stopped, so a stolen login can never overwrite your data. In a terminal: <code>python app.py --restore FILE.hapbak</code> (add <code>--force</code> to move an existing database aside first).</p></div>""")

page("deadlines.html", """<h1>Deadlines</h1><p class="mute">Everything with a date attached, computed from your records. Nothing is sent anywhere.</p>
<div class="tools"><a class="btn sec" href="{{ url_for('deadlines_ics') }}">{{ ic('calendar',15) }} Add to my calendar (.ics)</a></div>
{% for title,cls,items in buckets %}<div class="card"><h2>{{ title }} <span class="small mute">({{ items|length }})</span></h2>
{% for due,label,url,grp in items %}<a class="dl" href="{{ url }}"><span class="w">{{ due.isoformat() }}</span><span>{{ label }}</span>{% if due<t %}<span class="tag high">{{ (t-due).days }}d overdue</span>{% endif %}<span class="g">{{ grp }}</span></a>
{% else %}<p class="mute small" style="margin:0">Nothing here.</p>{% endfor %}</div>{% endfor %}""")

page("import.html", """<h1>Import {{ title|lower }} from CSV</h1><p class="mute">Add many records at once from a spreadsheet. Save it as CSV (UTF-8). Up to 500 rows. Do not include patient information.</p>
<div class="card"><h2>1. Use these columns</h2><p class="small">{% for c in cols %}<code>{{ c[1] }}</code>{% if c[2]=='date' %} <span class="mute">(YYYY-MM-DD)</span>{% elif c[2]=='select' %} <span class="mute">({{ c[3]|join(' / ') }})</span>{% endif %}{% if not loop.last %}, {% endif %}{% endfor %}</p>
<a class="btn sec sm" href="{{ url_for('import_template',name=name) }}">Download blank template</a></div>
<form method="post" enctype="multipart/form-data" class="card"><input type="hidden" name="csrf" value="{{ csrf() }}"><h2>2. Upload</h2><input type="file" name="file" accept=".csv,text/csv" required>
<p class="act" style="margin-top:1rem"><button class="btn">Import</button> <a class="btn sec" href="{{ url_for('elist',name=name) }}">Cancel</a></p></form>""")
