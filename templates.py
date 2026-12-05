BASE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{% block title %}HIPAA Audit Prep Tracker{% endblock %}</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d2433;--mute:#667085;--line:#e3e6eb;--brand:#0b6b63;--hi:#b42318;--med:#b54708;--ok:#067647}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--ink)}
nav{background:var(--brand);color:#fff;padding:.6rem 1rem;display:flex;gap:1rem;flex-wrap:wrap;align-items:center}
nav a{color:#fff;text-decoration:none;opacity:.9}nav a:hover{opacity:1;text-decoration:underline}nav .sp{flex:1}
nav form{display:inline}nav button{background:none;border:1px solid #fff8;color:#fff;border-radius:6px;padding:.2rem .6rem;cursor:pointer}
main{max-width:1000px;margin:1.2rem auto;padding:0 1rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:1rem 1.2rem;margin-bottom:1rem}
h1{font-size:1.4rem;margin:.2rem 0 1rem}h2{font-size:1.1rem}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:.45rem .5rem;border-bottom:1px solid var(--line);vertical-align:top}
input,select,textarea{width:100%;padding:.45rem;border:1px solid #c7ccd4;border-radius:6px;font:inherit}
label{display:block;margin:.7rem 0 .2rem;font-weight:600}
.btn{background:var(--brand);color:#fff;border:0;border-radius:6px;padding:.5rem .9rem;cursor:pointer;text-decoration:none;display:inline-block;font:inherit}
.btn.sec{background:#fff;color:var(--ink);border:1px solid #c7ccd4}.btn.del{background:var(--hi)}
.flash{background:#fff4e5;border:1px solid #f5c26b;padding:.6rem 1rem;border-radius:8px;margin-bottom:1rem}
.tag{display:inline-block;padding:0 .5rem;border-radius:99px;font-size:.78rem;font-weight:600;color:#fff}
.high{background:var(--hi)}.med{background:var(--med)}.ok{background:var(--ok)}.prop{background:#5925dc}
.score{font-size:3rem;font-weight:700;color:var(--brand)}.mute{color:var(--mute)}.small{font-size:.85rem}
.disc{font-size:.8rem;color:var(--mute);margin-top:2rem;text-align:center}
@media print{nav,.noprint,.disc{display:none}body{background:#fff}.card{border:0;break-inside:avoid}}
</style></head><body>
{% if session.user %}<nav><strong>HIPAA Audit Prep</strong><a href="{{ url_for('dashboard') }}">Dashboard</a>{% if session.role!='viewer' %}<a href="{{ url_for('start') }}">Get started</a>{% endif %}<a href="{{ url_for('risk') }}">Risk analysis</a>
<a href="{{ url_for('policies') }}">Policies</a>{% for k,e in entities.items() %}<a href="{{ url_for('elist',name=k) }}">{{ e[0] }}</a>{% endfor %}
<span class="sp"></span><a href="{{ url_for('binder') }}">Audit binder</a>{% if session.role!='viewer' %}<a href="{{ url_for('audit_view') }}">Audit log</a>{% endif %}<a href="{{ url_for('account') }}">Account</a>
{% if session.role=='admin' %}<a href="{{ url_for('users') }}">Users</a><a href="{{ url_for('updates') }}">Updates</a><a href="{{ url_for('backup_view') }}">Backup</a>{% endif %}
{% if quittable() and session.role=='admin' %}<form method="post" action="{{ url_for('quit_app') }}"><input type="hidden" name="csrf" value="{{ csrf() }}"><label class="small" style="display:inline;font-weight:400"><input type="checkbox" required style="width:auto"> stop for everyone</label> <button>Quit</button></form>{% endif %}<form method="post" action="{{ url_for('logout') }}"><input type="hidden" name="csrf" value="{{ csrf() }}"><button>Log out ({{ session.user }})</button></form></nav>{% endif %}
<main>{% for m in get_flashed_messages() %}<div class="flash">{{ m }}</div>{% endfor %}{% block body %}{% endblock %}
<p class="disc">Stores compliance records only. Never enter patient names or PHI. This is a self-assessment record-keeping tool. It is not legal advice, creates no attorney-client relationship, does not certify or guarantee HIPAA compliance, and is not endorsed by HHS/OCR (no HIPAA certification exists). Regulatory text last reviewed Dec 2026; confirm current law with qualified counsel. <a href="{{ url_for('terms') }}" style="color:inherit">License terms</a></p></main></body></html>"""

TEMPLATES = {"base.html": BASE}
def page(name, body):
    TEMPLATES[name] = "{% extends 'base.html' %}{% block body %}" + body + "{% endblock %}"

page("setup.html", """<div class="card"><h1>First-time setup</h1><p>Create the administrator account. Data stays on this computer.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}">
<label>Practice name</label><input name="practice" required>
<label>Your full name</label><input name="your_name" required autocomplete="name">
<details class="small"><summary>Security and Privacy Officials (optional: defaults to you)</summary><label>Security Official</label><input name="security_officer" placeholder="Same as you"><label>Privacy Official</label><input name="privacy_officer" placeholder="Same as you"></details>
<label>State where the practice operates</label><select name="state">{% for k,s in states.items() %}<option value="{{ k }}" {% if k=='WA' %}selected{% endif %}>{{ s.name }}</option>{% endfor %}</select><p class="small mute">Applies that state's stricter rules on top of HIPAA. Changeable later by an admin.</p>
<label>Admin username</label><input name="username" required autocomplete="username">
<label>Password (12+ characters, mixed case, a digit)</label><input type="password" name="password" required autocomplete="new-password">
<label>Confirm password</label><input type="password" name="confirm" required autocomplete="new-password">
<label style="display:flex;gap:.5rem;font-weight:400"><input type="checkbox" name="ack" value="1" required style="width:auto"> I understand this tool is a self-assessment aid, not legal advice or a compliance certification; I will not enter patient PHI; and my practice is solely responsible for its HIPAA compliance and for having policies reviewed by qualified counsel. I have read the <a href="{{ url_for('terms') }}" target="_blank">license terms</a> and agree to them.</label><p><button class="btn">Create account</button></p></form></div>""")

page("login.html", """<div class="card" style="max-width:380px;margin:3rem auto"><h1>Sign in</h1><form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}">
<label>Username</label><input name="username" required autofocus autocomplete="username"><label>Password</label><input type="password" name="password" required autocomplete="current-password">
<p><button class="btn">Sign in</button></p></form></div>""")

page("dashboard.html", """<h1>{{ practice() }} - audit readiness</h1>
{% if review %}<div class="card" style="border-color:#f5c26b;background:#fffaf0"><strong>Legal content update to review</strong><p>{{ review }}</p><p class="small mute">Read the changed items (Risk analysis, the Incident and Privacy policies, and this page's state notes), update your adopted policies if needed, then record the review.</p>
<form method="post" action="{{ url_for('updates_reviewed') }}"><input type="hidden" name="csrf" value="{{ csrf() }}"><button class="btn">I reviewed these changes</button></form></div>{% endif %}
{% if steps and not steps|selectattr(1)|list|length == steps|length %}<div class="card"><h2>Getting started: {{ steps|selectattr(1)|list|length }} of {{ steps|length }} done</h2>
<div style="background:#e3e6eb;border-radius:99px;height:10px;margin:.4rem 0 .8rem"><div style="background:var(--brand);height:10px;border-radius:99px;width:{{ (steps|selectattr(1)|list|length * 100 / steps|length)|round }}%"></div></div>
{% for label,done,note,link in steps %}<div style="padding:.15rem 0">{% if done %}<span class="tag ok">done</span>{% else %}<span class="tag med">to do</span>{% endif %} <a href="{{ link }}">{{ label }}</a> <span class="small mute">{{ note }}</span></div>{% endfor %}</div>{% endif %}
<div class="card"><div class="score">{{ score }}%</div><div class="mute">internal self-assessment score (not a compliance determination). {{ findings|length }} open finding(s).</div>
<p class="small mute"><span class="tag prop">2027-ready</span> {{ nprop }} of {{ nq }} questions relate to requirements in the proposed (not yet final) HHS Security Rule update.</p></div>
{% if state().sources %}<div class="card"><strong>State module: {{ state().name }}</strong> <span class="small mute">(content v{{ cver }}; checked {{ state().verified_on }} against the sources below; secondary summaries were used for some points)</span>
<ul class="small">{% for v in state().verify %}<li>Confirm with counsel: {{ v }}</li>{% endfor %}</ul><div class="small">{% for l,u in state().sources %}<a href="{{ u }}" rel="noreferrer noopener" target="_blank">{{ l }}</a>{% if not loop.last %} &middot; {% endif %}{% endfor %}</div></div>
{% else %}<div class="card"><span class="tag med">no state module</span> Only federal HIPAA rules are applied. Choose a state under Users &amp; settings.</div>{% endif %}
<div class="card"><h2>Items to review before an audit</h2>{% if not findings %}<p>Nothing outstanding.</p>{% endif %}
<table>{% for sev,msg,link in findings %}<tr><td style="width:60px"><span class="tag {{ sev }}">{{ sev }}</span></td><td><a href="{{ link }}">{{ msg }}</a></td></tr>{% endfor %}</table></div>""")

page("risk.html", """<h1>Security risk analysis</h1><p class="mute">Answer each item honestly. "No" and "Partial" on high-impact items become findings. <span class="tag prop">2027-ready</span> marks items the proposed rule would require.</p>
{% if first %}<p class="card">Showing the highest-impact questions first. <a href="{{ url_for('risk') }}">Show all questions</a></p>{% else %}<p class="small"><a href="{{ url_for('risk', first=1) }}">Start with the most important questions only</a></p>{% endif %}
<form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}">
{% for s,qs in groups %}<div class="card"><h2>{% if s=='State' %}{{ state().name }} requirements{% else %}{{ s }} safeguards{% endif %}</h2>{% for q in qs %}{% set a = ans.get(q[0], ('','')) %}
<div id="{{ q[0] }}" style="padding:.5rem 0;border-top:1px solid var(--line)"><strong>{{ q[0] }}</strong> {{ q[3] }}
{% if q[5] %}<span class="tag prop">2027-ready</span>{% endif %}<div class="small mute">{% if not q[2].startswith('NPRM') %}45 CFR {% endif %}{{ q[2] }} - impact {{ q[4] }}/3</div>
<div style="display:flex;gap:.5rem;margin-top:.3rem"><select name="s_{{ q[0] }}" style="width:130px">
<option value="">Unanswered</option>{% for o in ['Yes','Partial','No','N/A'] %}<option {% if a[0]==o %}selected{% endif %}>{{ o }}</option>{% endfor %}</select>
<input name="n_{{ q[0] }}" value="{{ a[1] }}" placeholder="Evidence / notes (no PHI)" maxlength="2000"></div></div>{% endfor %}</div>{% endfor %}
{% if session.role!='viewer' %}<button class="btn">Save</button>{% endif %}</form>""")

page("policies.html", """<h1>Policies &amp; procedures</h1><p class="mute"><strong>Drafting notes:</strong> Templates are generic starting points, not legal advice. Items in [brackets] are commitments your practice chooses; an auditor measures you against what your policy says, so edit each to match what you actually do. A policy cannot be adopted while brackets remain. State law may impose stricter rules. Templates are starting points. Review with your attorney/consultant, adapt, then adopt.</p>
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

page("list.html", """<h1>{{ title }}</h1>{% if session.role!='viewer' %}<p><a class="btn" href="{{ url_for('eform',name=name) }}">+ Add</a></p>{% endif %}
<div class="card"><table><tr>{% for f in fields %}<th>{{ f[1] }}</th>{% endfor %}<th></th></tr>
{% for r in rows %}<tr>{% for f in fields %}<td>{{ r[f[0]] }}</td>{% endfor %}<td class="noprint">{% if session.role!='viewer' %}<a href="{{ url_for('eform',name=name,rid=r.id) }}">Edit</a>{% endif %}</td></tr>
{% else %}<tr><td colspan="{{ fields|length+1 }}" class="mute">Nothing recorded yet.</td></tr>{% endfor %}</table></div>""")

page("form.html", """<h1>{{ title }}</h1><form method="post" class="card"><input type="hidden" name="csrf" value="{{ csrf() }}">
{% for f,label,t,opts in fields %}<label>{{ label }}</label>
{% if t=='select' %}<select name="{{ f }}"><option value=""></option>{% for o in opts %}<option {% if row.get(f)==o %}selected{% endif %}>{{ o }}</option>{% endfor %}</select>
{% elif t=='area' %}<textarea name="{{ f }}" rows="4">{{ row.get(f,'') }}</textarea>
{% elif t=='date' %}<input type="date" name="{{ f }}" value="{{ row.get(f,'') }}">
{% elif t=='int' %}<input name="{{ f }}" inputmode="numeric" value="{{ row.get(f,'') }}">
{% else %}<input name="{{ f }}" value="{{ row.get(f,'') }}">{% endif %}{% endfor %}
<p><button class="btn">Save</button> <a class="btn sec" href="{{ url_for('elist',name=name) }}">Cancel</a></p></form>
{% if row.get('id') %}<form method="post" action="{{ url_for('edelete',name=name,rid=row.id) }}" ><input type="hidden" name="csrf" value="{{ csrf() }}"><label class="small" style="display:inline;font-weight:400"><input type="checkbox" required style="width:auto"> sure</label> <button class="btn del">Delete</button></form>{% endif %}""")

page("audit.html", """<h1>Audit log</h1><div class="card">{% if ok %}<span class="tag ok">chain verified</span> No tampering detected.{% else %}<span class="tag high">TAMPERING DETECTED</span> chain broken at entry {{ bad }}.{% endif %}</div>
<div class="card"><strong>Integrity anchor</strong> <code style="word-break:break-all">{{ anchor }}</code>
<p class="small mute">The log is protected by a secret key, but anyone who copies this whole computer's data folder could still rewrite it. Save this value somewhere outside this computer (print it, email it to yourself, put it in your password manager) at least monthly and whenever you export the binder. Later, paste an old value here to prove that nothing before it was changed or removed.</p>
<form method="post" action="{{ url_for('audit_anchor') }}"><input type="hidden" name="csrf" value="{{ csrf() }}"><input name="anchor" placeholder="123:abcdef... (a value you saved earlier)" style="max-width:640px"> <button class="btn sec">Check</button></form></div>
<div class="card"><table><tr><th>Time (UTC)</th><th>User</th><th>Action</th><th>Detail</th></tr>{% for r in rows %}<tr><td>{{ r.ts }}</td><td>{{ r.user }}</td><td>{{ r.action }}</td><td>{{ r.detail }}</td></tr>{% endfor %}</table></div>""")

page("users.html", """<h1>Users &amp; settings</h1>
<div class="card"><h2>Practice</h2><form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="settings">
<label>Practice name</label><input name="practice" value="{{ s.practice }}"><label>Security Official</label><input name="security_officer" value="{{ s.security_officer }}">
<label>Privacy Official</label><input name="privacy_officer" value="{{ s.privacy_officer }}"><label>State</label><select name="state">{% for k,x in states.items() %}<option value="{{ k }}" {% if k==s.state %}selected{% endif %}>{{ x.name }}</option>{% endfor %}</select><p><button class="btn">Save</button></p></form></div>
<div class="card"><h2>Two-factor sign-in</h2><form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="require_mfa"><label style="font-weight:400"><input type="checkbox" name="on" value="1" style="width:auto" {% if require_mfa %}checked{% endif %}> Require everyone to use an authenticator app (recommended)</label><p><button class="btn sec">Save</button></p></form></div>
<div class="card"><h2>Accounts</h2><table>{% for u in users %}<tr><td>{{ u.username }}</td><td>{{ u.role }}</td><td>{% if u.mfa %}<span class="tag ok">2FA on</span>{% else %}<span class="tag med">no 2FA</span>{% endif %}</td><td>
<form method="post" style="display:inline"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="unlock"><input type="hidden" name="username" value="{{ u.username }}"><button class="btn sec">Unlock</button></form>
<form method="post" style="display:inline"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="reset_pw"><input type="hidden" name="username" value="{{ u.username }}"><input type="password" name="password" placeholder="temporary password" style="width:170px" autocomplete="new-password"><button class="btn sec">Reset password</button></form>
{% if u.mfa %}<form method="post" style="display:inline"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="reset_mfa"><input type="hidden" name="username" value="{{ u.username }}"><button class="btn sec">Reset 2FA</button></form>{% endif %}</td><td>{% if u.username!=session.user %}<form method="post" onsubmit="return confirm('Delete user?')"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="delete"><input type="hidden" name="username" value="{{ u.username }}"><button class="btn del">Remove</button></form>{% endif %}</td></tr>{% endfor %}</table></div>
<div class="card"><h2>Add user</h2><form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="add">
<label>Username</label><input name="username" required><label>Password</label><input type="password" name="password" required autocomplete="new-password">
<label>Role (viewer = read-only)</label><select name="role">{% for r in roles %}<option>{{ r }}</option>{% endfor %}</select><p><button class="btn">Add</button></p></form></div>""")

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
<div class="card"><h2>Progress</h2>{% for label,done,note,link in steps %}<div>{% if done %}<span class="tag ok">done</span>{% else %}<span class="tag med">to do</span>{% endif %} <a href="{{ link }}">{{ label }}</a> <span class="small mute">{{ note }}</span></div>{% endfor %}</div>
<div class="card" id="staff"><h2>1. Your team</h2><p class="small mute">One person per line, as <em>Name, Role</em>. Include everyone who can see patient information, including part-time and contractors.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="staff"><textarea name="staff" rows="6" placeholder="Pat Lee, Dentist&#10;Sam Cruz, Hygienist&#10;Jo Park, Front desk"></textarea><p><button class="btn">Add team</button></p></form></div>
<div class="card" id="vendors"><h2>2. Vendors that touch patient information</h2><p class="small mute">Tick what you use. Each needs a signed Business Associate Agreement, and you can rename them to the real company afterward.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="vendors">{% for v in vendors %}<label style="font-weight:400;margin:.2rem 0"><input type="checkbox" name="v" value="{{ v }}" style="width:auto"> {{ v }}</label>{% endfor %}
<label>Others (one per line)</label><textarea name="custom" rows="2"></textarea><p><button class="btn">Add vendors</button></p></form></div>
<div class="card" id="devices"><h2>3. Devices and places patient information lives</h2><p class="small mute">How many of each? (Leave blank for none.)</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}"><input type="hidden" name="act" value="devices"><div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:.4rem">{% for d in devices %}<label style="font-weight:400">{{ d }} <input name="n_{{ d }}" inputmode="numeric" style="width:70px;display:inline-block"></label>{% endfor %}</div><p><button class="btn">Add devices</button></p></form></div>
<div class="card"><h2>Then</h2><ol><li><a href="{{ url_for('risk', first=1) }}">Answer the most important risk questions</a></li><li><a href="{{ url_for('policies') }}">Adopt your policies</a> (fast start available)</li><li>Open the dashboard: it lists what an auditor would look at first</li></ol></div>""")

page("login_mfa.html", """<div class="card" style="max-width:380px;margin:3rem auto"><h1>Two-factor code</h1><p class="small mute">Enter the 6-digit code from your authenticator app, or one of your recovery codes.</p><form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}">
<label>Code</label><input name="code" required autofocus autocomplete="one-time-code" inputmode="numeric" maxlength="20"><p><button class="btn">Verify</button> <a class="btn sec" href="{{ url_for('login') }}">Cancel</a></p></form></div>""")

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
