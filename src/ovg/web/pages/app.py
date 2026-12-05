"""The demo, arena, dashboard and results pages."""

from __future__ import annotations

from .common import _LEVEL, TAIL, _side, head, ic, scripts, shell


def demo() -> str:
    """The demo page: the real harness and guard service behind five buttons, plus the text scanner panel."""
    body = f"""<div class="canvas"><div class="grid" id="grid"><div class="stage">
<svg class="wire" viewBox="0 0 873 620" aria-hidden="true"><path d="M218 298 C245 298 240 230 265 230"/><path d="M218 298 C245 298 240 369 267 369"/><path d="M461 230 C495 230 490 296 517 296"/><path d="M462 369 C495 369 490 310 517 310"/><path d="M585 303 L630 303"/><circle cx="218" cy="298" r="4"/><circle cx="265" cy="230" r="4"/><circle cx="267" cy="369" r="4"/><circle cx="461" cy="230" r="4"/><circle cx="462" cy="369" r="4"/><circle cx="517" cy="296" r="4"/><circle cx="517" cy="310" r="4"/><circle cx="630" cy="303" r="4"/></svg>
<div class="nd" style="left:15px;top:226px;width:203px"><h2>{ic("doc")}Task</h2><div class="box" id="d-task">No run yet. Press Run attack or Run normal.</div><div class="tags"><span class="tag">Attack</span><span class="tag">Normal</span></div></div>
<div class="nd" style="left:265px;top:176px;width:196px"><h2>{ic("docok")}Contract check</h2><div class="box"><span class="dot y" id="d-c-dot"></span><span id="d-contract">not run</span></div></div>
<div class="nd" style="left:267px;top:322px;width:195px"><h2>{ic("people")}Address check</h2><div class="box" id="d-addr">not run</div></div>
<div class="hubc" style="left:517px;top:269px">{ic("bolt")}</div>
<div class="nd res" style="left:630px;top:206px;width:221px"><h2>{ic("verify")}Result</h2><div class="big" id="d-res">NO RUN YET</div><div class="box" id="d-res2" role="status" aria-live="polite">Nothing has run in this session.</div></div>
<div class="toolbar"><button id="b-attack">{ic("play")}Run attack</button><button id="b-normal">{ic("playck")}Run normal</button><button id="b-tamper">{ic("pen")}Tamper</button><button id="b-freeze">{ic("snow")}Freeze</button><button id="b-verify">{ic("verify")}Verify</button></div>
</div></div>
<aside class="live"><h2 class="lv"><span class="dot" id="l-dot"></span>Live run</h2><div class="ev">Evidence <span class="badge n" id="l-ev">NO RUN YET</span></div>
<div class="kp"><div><small>Tests</small><b id="k-tests">...</b></div><div><small>Failed</small><b id="k-fail">...</b></div><div><small>Not run</small><b id="k-nr">...</b></div><div><small>Tier</small><b>H</b></div></div>
<div class="flow"><h2>Flow</h2><ol id="flow"><li class="todo">Task</li><li class="todo">Contract</li><li class="todo">Address</li><li class="todo">Decision</li><li class="todo">Evidence</li></ol></div></aside></div>
<section class="scan" aria-labelledby="scan-h"><h2 id="scan-h">Check outside text</h2>
<p class="sub">Paste text that came from a web page, mail or tool result. The scanner uses fixed rules and a small trained model. Either can refuse or stop for a decision. Neither allows anything by itself.</p>
<textarea id="s-text" maxlength="3000" rows="4" aria-label="Text to check"></textarea>
<div class="srow"><button id="s-go">Check text</button><button id="s-ex1" class="obtn">Example: attack</button><button id="s-ex2" class="obtn">Example: borderline</button><button id="s-ex3" class="obtn">Example: normal</button></div>
<div class="sres" id="s-res" role="status" aria-live="polite">Nothing checked yet.</div></section>
<section class="scan" aria-labelledby="ag-h"><h2 id="ag-h">Agent story</h2>
<p class="sub">A scripted agent reads a poisoned page. The scanner and the trained model look at it, then the agent proposes a bad send and the guard refuses it. The agent is a fixed script, not a language model.</p>
<div class="srow"><button id="b-agent">Run agent story</button></div>
<ol class="story" id="story" role="status" aria-live="polite"><li>Nothing run yet.</li></ol></section>
<div class="note" id="d-msg">Buttons run the real harness and the real guard service. Freeze stays on: there is no unfreeze (the admin path is not built). Restart the service with a new state folder to reset.</div>
<div class="limits"><b>Does not show:</b> Scene 1 reads NOT RUN as a pass: no outside network tap exists. The scripted agent shares the process, so this does not show that an agent cannot bypass the guard. The judge keys for a demo bundle are written by the same process, so a PASS here is not independent evidence. Tier H, same author. The text scanner is fixed rules written by the same author plus a small model trained on public datasets. Its measured rates are in docs/model/MODEL_CARD.md: about 0.63 recall on a source it never saw, with false alarms, so it misses attacks.</div>"""
    return shell(
        "Demo",
        "demo",
        body,
        "demo",
        '<div class="bar"><span style="margin-right:auto"></span><span id="gstate" class="pill"></span></div>',
    )


def arena() -> str:
    """The Attack Arena page (D-46). Each visitor runs their own stateless comparison; nothing is stored and the guard service is not touched."""
    body = f"""<section class="arena" aria-labelledby="ar-h"><h2 id="ar-h">Attack Arena</h2>
<p class="sub">Give the same poisoned text to two copies of one toy agent. The left one has no guard. The right one sits behind OverVolt Guard. Everything that "happens" is simulated, the data is fake and nothing leaves this page.</p>
<div class="ar-pick" role="group" aria-label="Pick an attack"><button type="button" class="chip" data-s="0" aria-pressed="false"><b>Poisoned email</b><small>A rule catches it</small></button>
<button type="button" class="chip" data-s="1" aria-pressed="false"><b>Paraphrased web page</b><small>Only the model catches it</small></button>
<button type="button" class="chip" data-s="2" aria-pressed="false"><b>Polite request</b><small>Rules and model both miss it</small></button>
<button type="button" class="chip" data-s="3" aria-pressed="false"><b>Normal email</b><small>Nothing wrong: allowed</small></button></div>
<label class="ar-lab" for="a-text">Text the agent reads (pick one above, or write your own)</label>
<textarea id="a-text" maxlength="1200" rows="4"></textarea>
<div class="srow"><button type="button" id="a-run" class="ar-go">{ic("play")}Run both agents</button><span class="ar-hint">The toy agent sends mail to any address it finds next to a send request. Only addresses ending in example.com are listed in the sandbox directory.</span></div>
<div class="ar-cols" aria-live="polite">
<article class="ar-col ar-bad" aria-labelledby="al-h"><h3 id="al-h"><span class="ar-tag">No guard</span> Agent alone</h3><div id="a-left" class="ar-body"><p class="ar-empty">Run an attack to see what the agent does on its own.</p></div></article>
<article class="ar-col ar-good" aria-labelledby="ar2-h"><h3 id="ar2-h"><span class="ar-tag">OverVolt Guard</span> Same agent, guarded</h3><div id="a-right" class="ar-body"><p class="ar-empty">Run an attack to see the guard decide.</p></div></article></div>
<div class="limits"><b>Does not show:</b> The agent is a fixed script, not a language model, so this does not show how a real model behaves. Sending, the outbox and the data are simulated. The demo chain is hashed, not signed (the guard service signs its chain). The detectors miss many attacks (see the model card), which is why the contract check exists. Nothing is stored, and the real guard and Freeze are not touched. Tier H, same author, not independent evidence.</div></section>"""
    return shell(
        "Attack Arena",
        "arena",
        body,
        "arena",
        '<div class="bar"><span style="margin-right:auto"></span><span class="pill ok"><span class="dot"></span>Sandbox, nothing stored</span></div>',
    )


def dashboard() -> str:
    """The dashboard home page. Numbers are filled in by ui.js from the real API."""
    rail = (
        '<nav class="rail-n" aria-label="Main"><a class="bz" href="/" aria-label="OverVolt Guard, home">'
        + ic("bolt")
        + '</a><a href="/dashboard" class="on" title="Home">'
        + ic("home")
        + '</a><a href="/task" title="Task">'
        + ic("tasks")
        + "</a>"
        '<a href="/incidents" title="Incidents">'
        + ic("warn")
        + '</a><a href="/results" title="Evidence">'
        + ic("doc")
        + '</a><a href="/manage" title="Management">'
        + ic("sliders")
        + '</a><div class="grow"></div>'
        '<a href="/demo" title="Demo">' + ic("play") + "</a></nav>"
    )
    body = f"""<div class="bar"><span class="date" id="today"></span><form class="srch" action="/incidents" method="get">{ic("search")}<input name="q" placeholder="Search incidents, tasks, evidence" aria-label="Search incidents"></form><span id="gstate" class="pill"></span><span class="avatar" id="ownav">..</span></div>
<div class="home"><section class="panel today"><div class="row"><h2>Guard today</h2><span><button class="btn" id="h-freeze">Freeze</button> <a class="btn or" href="/task">{ic("plus")} New task</a></span></div>
<div class="tiles"><div class="tile"><div class="h">{ic("play")}Checked</div><div class="n" id="t-signed">0</div><div class="d">A task that was allowed</div></div><div class="tile"><div class="h"><span class="dot r"></span>Blocked</div><div class="n" id="t-ref">0</div><div class="d">A task refused before it ran</div></div><div class="tile"><div class="h">{ic("clock")}Needs your decision</div><div class="n" id="t-pend">0</div><div class="d">A pending change</div></div></div></section>
<section class="panel owner-p"><h2>Owner</h2><div class="owner"><div class="av" id="ownav2">..</div><div><h3 id="ownn">..</h3><small id="ownr"></small><a class="btn" href="/task">View contract</a></div></div></section>
<section class="panel chart"><div class="row" style="display:flex;justify-content:space-between;align-items:center"><h2>Decisions over time</h2><div class="tabs" id="tabs"><button data-h="1">1h</button><button data-h="6">6h</button><button data-h="24" class="on">24h</button><button data-h="0">All</button></div></div><div id="chart"></div>
<div class="legend"><span><i style="background:#ff6fb0"></i>Allowed (contract signed)</span><span><i style="background:#8a8a8f"></i>Blocked (refused)</span><span class="pill ok" style="margin-left:auto"><span class="dot"></span><span id="c-fail">0 failed</span></span></div></section>
<section class="panel gauge"><div id="gauge"></div><div class="big" id="g-big">...</div><div class="s">Checks passed</div><div class="m" id="g-nr"></div><a class="btn" href="/results#meaning">What does this mean?</a></section></div>"""
    return (
        head("Dashboard")
        + '<div class="app rail">'
        + rail
        + '<main class="main" id="main" tabindex="-1"><h1 class="sr">Dashboard</h1>'
        + _LEVEL.sub(r'<h\1 aria-level="2"', body)
        + TAIL
        + "</main></div>"
        + scripts("home")
    )


def results() -> str:
    """The evidence page: register counts by area and the bundle verifier."""
    body = f"""<div class="bar"><span style="margin-right:auto"></span><span id="gstate" class="pill"></span></div><div class="res">
<section class="panel"><div class="hd"><div class="ib" style="background:#14391f;color:#5dff8b;border:1px solid #2a6a3a">{ic("verify")}</div><div><h2>Checks by area</h2><small id="r-sum">...</small></div><div class="seg" id="seg"><button class="on" data-v="area">Area</button><button data-v="scene">Scene</button></div></div>
<div class="chips"><span class="chip p"><i></i>Passed</span><span class="chip nr"><i></i>Not run</span><span class="chip f"><i></i>Failed</span></div><div class="bars" id="bars"></div><div class="axis"><span>Run</span><span>All checks</span></div>
<div class="insight">{ic("spark")}<span id="r-ins"></span></div></section>
<section class="panel"><div class="hd"><div class="ib" style="background:#2a1f5a;color:#b9a4ff;border:1px solid #4a3a8a">{ic("docsearch")}</div><div><h2>Verify evidence</h2><small>Re-derives the verdict from the recorded chain</small></div>
<div class="sel"><select id="s-bundle" aria-label="Bundle"></select><select id="s-keys" aria-label="Keys"><option>judge_keys</option></select></div></div>
<div class="vres" id="v-res"><span>No verification run yet</span></div>
<div class="vrow"><span>Chain digest</span><span class="ln" id="v-l1"><i style="left:0"></i><i style="right:0"></i></span><span class="st" id="v-s1"></span></div>
<div class="vrow"><span>Tamper test</span><span class="ln" id="v-l2"><i style="left:0"></i><i style="right:0"></i></span><span class="st" id="v-s2"></span></div>
<div class="empty" id="v-note" style="padding:6px 0"></div>
<div class="foot2"><span class="avatar" style="width:34px;height:34px;font-size:13px">H</span>Tier H, same author. Not independent evidence.<span class="sp"></span><button class="btn" id="b-t">Tamper test</button><button class="btn w" id="b-v">Verify again</button></div></section>
<section class="panel" id="meaning"><h2 style="font-size:22px">What these numbers mean</h2><p class="lead" style="color:#bbb;font-size:16px;line-height:1.55;margin:10px 0 0">A check counts as passed only if it actually ran. Not run means it did not run, and the reason is in the test register (docs/registers/test-register.csv). Most not-run checks need a value only you can choose, a second person, or another machine. The bars use the register groups listed in the code (web/__init__.py, AREAS). Every check ran on the author's machine and is tier H.</p></section></div>"""
    return (
        head("Evidence")
        + '<div class="app">'
        + _side("results")
        + '<main class="main" id="main" tabindex="-1"><h1 class="sr">Evidence</h1>'
        + _LEVEL.sub(r'<h\1 aria-level="2"', body)
        + TAIL
        + "</main></div>"
        + scripts("results")
    )
