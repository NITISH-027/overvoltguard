"""The incident list, incident detail, management and directory pages."""

from __future__ import annotations

import html

from .common import shell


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
