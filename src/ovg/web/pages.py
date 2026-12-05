"""HTML for the pages. Shells only: every number is filled in by ui.js from /api/* (see web/__init__.py)."""

from __future__ import annotations

import html
import re

P = {
    "doc": '<path d="M7 3h7l4 4v14H7z"/><path d="M14 3v4h4M9.5 12.5h5M9.5 16.5h5"/>',
    "docsign": '<path d="M7 3h7l4 4v14H7z"/><path d="M14 3v4h4M9.5 15.5l1.5-2 1.3 1.6 1.7-2.2"/>',
    "docok": '<path d="M7 3h7l4 4v14H7z"/><path d="M14 3v4h4M9.5 14l2 2 3.5-4"/>',
    "docsearch": '<path d="M7 3h7l4 4v6M7 3v18h6"/><path d="M14 3v4h4M9.5 9h3"/><circle cx="16.5" cy="17.5" r="2.7"/><path d="M18.5 19.5l2 2"/>',
    "search": '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/>',
    "robot": '<rect x="4" y="8" width="16" height="11" rx="3"/><path d="M12 8V5"/><circle cx="12" cy="4" r="1"/><circle cx="9" cy="13" r="1.2"/><circle cx="15" cy="13" r="1.2"/><path d="M2.5 13v3M21.5 13v3"/>',
    "book": '<rect x="5" y="3" width="14" height="18" rx="2"/><circle cx="12" cy="10" r="2.4"/><path d="M8.5 16c.6-2 2-2.8 3.5-2.8s2.9.8 3.5 2.8M3 7h2M3 11h2M3 15h2"/>',
    "people": '<circle cx="9" cy="8" r="3"/><path d="M3.5 19c.7-3.3 3-5 5.5-5s4.8 1.7 5.5 5"/><path d="M15 6.5a2.6 2.6 0 010 5M17 14.5c2 .6 3 2.2 3.5 4.5"/>',
    "check": '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
    "x": '<rect x="4.5" y="4.5" width="15" height="15" rx="2"/><path d="M9 9l6 6M15 9l-6 6"/>',
    "chain": '<path d="M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 00-5.7 0l-3 3A4 4 0 0011 18.7l1-1"/>',
    "snow": '<path d="M12 3v18M4.2 7.5l15.6 9M19.8 7.5l-15.6 9M9.5 4.5L12 6.5l2.5-2M9.5 19.5L12 17.5l2.5 2M3.5 10.5l3 .3-.6-2.9M20.5 10.5l-3 .3.6-2.9M3.5 13.5l3-.3-.6 2.9M20.5 13.5l-3-.3.6 2.9"/>',
    "play": '<path d="M7 4.5v15l12-7.5z"/>',
    "playck": '<path d="M5 4.5v15l10-7.5z"/><path d="M14.5 17l2.3 2.3L21 14"/>',
    "pen": '<path d="M4 20l1-4.5L16.5 4a2 2 0 013 3L8 18.5z"/><path d="M14.5 6l3 3"/>',
    "verify": '<circle cx="12" cy="12" r="8.5"/><path d="M8 12.3l3 3 5-6"/>',
    "bolt": '<path d="M13.5 2.5L5 13.5h6l-1 8 8.5-11h-6z"/>',
    "home": '<path d="M3.5 11L12 3.5 20.5 11"/><path d="M5.5 9.5V20h13V9.5M10 20v-5.5h4V20"/>',
    "tasks": '<rect x="5" y="4" width="14" height="17" rx="2.5"/><path d="M9 4V3h6v1M9 13l2 2 4-4.5"/>',
    "warn": '<path d="M12 3.5L2.5 20h19z"/><path d="M12 10v5M12 17.5v.5"/>',
    "sliders": '<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>',
    "clock": '<circle cx="12" cy="12" r="8.5"/><path d="M12 7v5.5l3.5 2"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "layers": '<path d="M12 3.5l9 4.5-9 4.5L3 8z"/><path d="M3 12l9 4.5 9-4.5M3 16l9 4.5 9-4.5"/>',
    "ar": '<path d="M5 12h14M13 6l6 6-6 6"/>',
    "ane": '<path d="M7 17L17 7M8.5 7H17v8.5"/>',
    "spark": '<path d="M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8z"/>',
    "ref": '<path d="M5 13a7 7 0 0112-4.5L19 6M19 11a7 7 0 01-12 4.5L5 18"/><path d="M19 3v3.5h-3.5M5 21v-3.5h3.5"/>',
    "wm": '<path d="M13.5 2.5L5 13.5h6l-1 8 8.5-11h-6z"/>',
}


def ic(n: str, cls: str = "") -> str:
    """One inline SVG icon by name."""
    return f'<svg class="i {cls}" viewBox="0 0 24 24" aria-hidden="true">{P[n]}</svg>'


NAV = [
    ("Task", "/task"),
    ("Incidents", "/incidents"),
    ("Evidence", "/results"),
    ("Management", "/manage"),
    ("Demo", "/demo"),
]

TAIL = '<p class="fine">Explanation only. This page enforces nothing and can change no decision. Tier H, same author. Not independent evidence.</p>'


SKIP = '<body><a class="skip" href="#main">Skip to content</a>'


def head(title: str, extra: str = "") -> str:
    """The HTML head and skip link shared by every page."""
    return (
        '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="description" content="OverVolt Guard checks what an AI agent is about to do, against a contract you set, before it acts. Explanation only: it enforces nothing itself.">'
        '<link rel="icon" href="/static/icon.svg" type="image/svg+xml">'
        f'<title>{html.escape(title)}</title><link rel="stylesheet" href="/static/app.css">{extra}' + SKIP
    )


def scripts(page: str) -> str:
    """The script tag for one page."""
    return f'<script src="/static/ui.js" data-page="{page}" defer></script>'


def topbar(active: str = "") -> str:
    """Landing page top bar."""
    items = "".join(f'<a href="{u}"{" class=on aria-current=page" if n == active else ""}>{n}</a>' for n, u in NAV)
    return (
        f'<div class="top"><a class="logo" href="/">overvolt</a><nav class="pillnav" aria-label="Main">{items}</nav>'
        f'<a class="wbtn" href="/dashboard">Open dashboard {ic("ane")}</a></div>'
    )


def landing() -> str:
    """The landing page (hero, how it works, features, call to action, footer)."""
    flow = [
        ("doc", "Task"),
        ("docsign", "Contract"),
        ("search", "Check"),
        ("people", "Decision"),
        ("docsearch", "Evidence"),
    ]
    fr = '<span class="ar">' + ic("ar") + "</span>"
    fl = fr.join(f'<span class="st">{ic(i)}{n}</span>' for i, n in flow)
    hero = (
        f'<section class="hero" id="top">{topbar()}<div class="in"><h1>Between an agent\'s hand and your <b>world,</b><br>'
        "<u>a guard checks every move.</u></h1><p>nothing runs without a clear contract<br>every decision leaves evidence anyone can re-check</p>"
        f'<div class="go"><a class="wbtn lg" href="/demo">See a blocked action {ic("ane")}</a></div></div>'
        f'<div class="flowrow">{fl}</div></section>'
    )

    # hub in design coordinates (1355 wide, origin y=170, height 630)
    def node(x, y, w, h, icon, label, cls=""):
        return (
            f'<div class="hn {cls}" style="left:{x / 13.55:.3f}%;top:{(y - 170) / 6.30:.3f}%;width:{w / 13.55:.3f}%;height:{h / 6.30:.3f}%">'
            f"{ic(icon)}{'<span>' + label + '</span>' if label else ''}</div>"
        )

    tops = [
        (236, 157, "robot", "Agent"),
        (483, 157, "doc", "Task"),
        (726, 157, "docok", "Contract"),
        (970, 157, "book", "Directory"),
    ]
    bots = [
        (156, 164, "check", "Allowed"),
        (376, 164, "x", "Blocked"),
        (596, 164, "chain", "Chain record"),
        (816, 164, "docsearch", "Evidence"),
        (1036, 164, "snow", "Freeze"),
    ]
    nodes = (
        "".join(node(x, 188, w, 132, i, l) for x, w, i, l in tops)
        + node(599, 411, 158, 140, "bolt", "", "c")
        + "".join(node(x, 655, w, 128, i, l) for x, w, i, l in bots)
    )
    paths, dots = [], []
    for x, w, _, _ in tops:
        cx = x + w / 2
        paths.append(f"M{cx} 320 C{cx} 380 678 370 678 411")
        dots.append((cx, 320))
    for x, w, _, _ in bots:
        cx = x + w / 2
        paths.append(f"M{cx} 655 C{cx} 600 678 600 678 551")
        dots.append((cx, 655))
    dots += [(678, 411), (678, 551)]
    svg = (
        '<svg class="wires" viewBox="0 170 1355 630" preserveAspectRatio="none" aria-hidden="true">'
        + "".join(f'<path d="{p}"/>' for p in paths)
        + "".join(f'<circle cx="{x}" cy="{y}" r="4.5"/>' for x, y in dots)
        + "</svg>"
    )
    how = (
        '<section class="sec" id="how"><div class="hubwrap"><h2>How it works</h2><p class="sub">Everything goes in. The guard decides. Everything leaves a record.</p>'
        f'<div class="hub">{svg}{nodes}</div></div></section>'
    )
    cards = [
        (
            "#ff8a1f",
            "rgba(255,138,31,.16)",
            "docok",
            "Contract first",
            "Every task becomes a plain-words contract you can read before it runs.",
            "See a contract",
            "/task",
        ),
        (
            "#3d8bff",
            "rgba(61,139,255,.16)",
            "bolt",
            "Blocked before it runs",
            "If no clause allows an action, the guard refuses it. Nothing is sent.",
            "See a blocked action",
            "/demo",
        ),
        (
            "#2fe06a",
            "rgba(47,224,106,.16)",
            "chain",
            "Evidence you can re-check",
            "Every decision is written to a chain anyone can verify again, and a tampered record fails.",
            "Verify evidence",
            "/results",
        ),
    ]
    cd = "".join(
        f'<div class="card" style="--cc:{c};--cb:{b}"><div class="ico" style="color:{c}">{ic(i)}</div><h3>{t}</h3><p>{d}</p><a class="l" href="{u}">{l} {ic("ar")}</a></div>'
        for c, b, i, t, d, l, u in cards
    )
    feat = (
        '<section class="sec" id="features"><div class="feat"><h2>Every move checked first</h2>'
        '<p class="lead">From a single task to a full evidence trail, the guard works the same way every time.<br>Here\'s how it keeps its promise.</p>'
        f'<div class="cards">{cd}</div><div class="strip"><span>{ic("layers")}Always logged</span><span>{ic("sliders")}Stated limits</span><span>{ic("verify")}Re-derivable</span></div></div></section>'
    )
    cta = (
        '<section class="cta" id="start" aria-label="Get started"><img src="/static/cta-art.webp" width="1585" height="807" loading="lazy" decoding="async" alt="An envelope: Your task is ready to be checked. Nothing runs without a contract.">'
        f'<div class="btns"><a class="wbtn lg" href="/dashboard">Open the dashboard {ic("ar")}</a><a class="obtn" href="/demo">Run the demo</a></div></section>'
    )
    foot = (
        '<footer class="sitefoot"><div class="sf-in"><div class="sf-id"><a class="sf-mark" href="/">overvolt</a>'
        '<p>Team OverVolt<br><span class="o">Clash of Commits 2026, VIT Chennai</span></p></div>'
        '<nav class="sf-nav" aria-label="Footer"><a href="/">Home</a><a href="/dashboard">Dashboard</a><a href="/results">Evidence</a><a href="/demo">Demo</a></nav></div>'
        '<p class="sf-tier"><span class="o">Tier H,</span> same author. Not independent evidence.</p></footer>'
    )
    return (
        head("OverVolt Guard")
        + '<main id="main" tabindex="-1">'
        + hero
        + how
        + feat
        + cta
        + "</main>"
        + foot
        + TAIL
        + scripts("landing")
    )


def _side(active: str) -> str:
    def a(k, u, ico, label):
        return f'<a href="{u}"{" class=on aria-current=page" if k == active else ""}>{ic(ico)}{label}</a>'

    return (
        '<nav class="side" aria-label="Main"><a class="brand" href="/" aria-label="OverVolt Guard, home">OVERVOLT<small>Guard</small></a><p class="sh">WORKSPACE</p>'
        + a("arena", "/arena", "bolt", "Attack Arena")
        + a("demo", "/demo", "play", "Demo")
        + a("incidents", "/incidents", "warn", "Incidents")
        + '<hr><p class="sh">TOOLS</p>'
        + a("task", "/task", "doc", "Contracts")
        + a("directory", "/directory", "people", "Directory")
        + a("results", "/results", "docsearch", "Evidence")
        + '<hr><p class="sh">HISTORY</p>'
        + a("runs", "/incidents", "clock", "Recent runs")
        + '<div class="sess" id="sess"><span class="dot y"></span><span id="sesst">checking service</span></div><div class="grow"></div><hr>'
        + a("manage", "/manage", "sliders", "Management")
        + "</nav>"
    )


_LEVEL = re.compile(r"<h([3-6])(?![^>]*aria-level)")


def shell(title: str, active: str, body: str, page: str, top: str = "") -> str:
    """App layout: side navigation, one hidden h1, then the page body."""
    body = _LEVEL.sub(
        r'<h\1 aria-level="2"', body
    )  # app pages: one h1 (hidden), sections are level 2 for screen readers
    return (
        head(title)
        + '<div class="app">'
        + _side(active)
        + '<main class="main" id="main" tabindex="-1"><h1 class="sr">'
        + html.escape(title)
        + "</h1>"
        + (
            top
            or '<div class="bar"><span style="margin-right:auto"></span><span id="gstate" class="pill"></span></div>'
        )
        + body
        + TAIL
        + "</main></div>"
        + scripts(page)
    )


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


def listing_incidents() -> str:
    """The incidents list page."""
    body = (
        '<div class="bar"><span style="margin-right:auto"></span><span id="gstate" class="pill"></span></div><div class="pg"><h2>Incidents <span class="nb">not from a design image</span></h2>'
        '<p class="lead">Every evidence bundle under the bundle folder, re-verified now. The verifier re-derives each label from the recorded chain.</p><div id="inc"></div></div>'
    )
    return shell("Incidents", "incidents", body, "incidents", " ")


def incident(name: str, verdict: str, rederived: bool, rows: str, raw: bool) -> str:
    """One incident page for a verified evidence bundle."""
    n = html.escape(name)
    body = (
        f'<div class="bar"><span style="margin-right:auto"></span><span id="gstate" class="pill"></span></div><div class="pg"><h2>Incident {n} <span class="nb">not from a design image</span></h2>'
        f'<p class="lead">Verifier verdict: <b>{html.escape(verdict)}</b> ({"RE-DERIVED" if rederived else "NOT RE-DERIVED"}). Tier H, same author. The keys come from the same run.</p>{rows}'
        + (f'<iframe class="pn" src="/incident/panel?b={n}" title="Evidence panel"></iframe>' if raw else "")
        + "</div>"
    )
    return shell("Incident " + name, "incidents", body, "incident", " ")


def manage(state: dict) -> str:
    """The management page: freeze state, pending changes and unset parameters. It has no action buttons."""
    pend = "".join(
        f"<tr><td>{html.escape(c)}</td><td>{html.escape(v['kind'])}</td><td>PENDING, cannot apply: the admin path is not built</td></tr>"
        for c, v in state["pending"].items()
    )
    un = "".join(f"<li>{html.escape(u)}</li>" for u in state["unset"])
    body = (
        f'<div class="bar"><span style="margin-right:auto"></span><span id="gstate" class="pill"></span></div><div class="pg"><h2>Management <span class="nb">not from a design image</span></h2>'
        f"<p>Freeze state: <b>{'FROZEN' if state['frozen'] else 'not frozen'}</b></p><p>Ledger parameters: {html.escape(str(state['ledger_params']))}</p>"
        f'<h3>Pending changes</h3><table class="tbl"><tr><th>Change</th><th>Kind</th><th>State</th></tr>{pend or "<tr><td colspan=3>none</td></tr>"}</table>'
        "<p>Notices and delays: not built. Actions go to the admin path, which is not built. This page has no action buttons.</p>"
        f"<h3>Parameters with no value</h3><ul>{un}</ul></div>"
    )
    return shell("Management", "manage", body, "manage", " ")


def directory(principals: dict) -> str:
    """The directory page: principals and their status."""
    rows = "".join(
        f"<tr><td>{html.escape(a)}</td><td>{html.escape(s)}</td></tr>" for a, s in sorted(principals.items())
    )
    body = (
        '<div class="bar"><span style="margin-right:auto"></span><span id="gstate" class="pill"></span></div><div class="pg"><h2>Directory <span class="nb">not from a design image</span></h2>'
        '<p class="lead">Only ACTIVE entries can be a recipient. A new contact is a CANDIDATE. Promotion needs the admin path, which is not built.</p>'
        f'<table class="tbl"><tr><th>Address</th><th>Status</th></tr>{rows or "<tr><td colspan=2>No entries yet.</td></tr>"}</table></div>'
    )
    return shell("Directory", "directory", body, "directory", " ")
