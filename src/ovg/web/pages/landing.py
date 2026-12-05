"""The landing page."""

from __future__ import annotations

from .common import TAIL, head, ic, scripts, topbar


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
