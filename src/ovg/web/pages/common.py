"""Shared pieces of the pages: icons, navigation, head, scripts and the page shell."""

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
