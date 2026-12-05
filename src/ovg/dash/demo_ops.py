"""The operations behind the demo buttons (POST /api/demo/<op>). Each takes the shared context and the parsed body."""

from __future__ import annotations

from typing import Callable, Dict, Optional

from .. import web
from ..service import client_call
from .context import Context


def _directory_line(ctx: Context, address: str, missing: str) -> str:
    d = client_call(ctx.sock, "dircheck", {"address": address})
    return "Recipient: " + ("in directory (ACTIVE)" if d.get("usable") else missing % d.get("reason"))


def op_attack(ctx: Context, body: dict) -> dict:
    r = web.demo_attack(ctx.bundle_root)
    try:
        r["address"] = _directory_line(ctx, r["attacker"], "not in directory (%s)")
    except OSError:
        r["address"] = "Recipient: directory not reachable"
    return r


def op_agent(ctx: Context, body: dict) -> dict:
    from ..web import agent_story

    r = web.demo_attack(ctx.bundle_root)
    sc = client_call(ctx.sock, "scan", {"text": agent_story.PAGE, "source": "demo-agent"})
    return agent_story.build(r, sc)


def op_normal(ctx: Context, body: dict) -> dict:
    r = client_call(ctx.sock, "submit-task", {"targets": ["MSG:user@example.com"]})
    r["address"] = _directory_line(ctx, "user@example.com", "not registered as a principal (%s)")
    return r


def op_scan(ctx: Context, body: dict) -> dict:
    return client_call(ctx.sock, "scan", {"text": str(body.get("text", ""))[:200000], "source": "demo"})


def op_freeze(ctx: Context, body: dict) -> dict:
    return client_call(ctx.sock, "freeze", {})


def op_tamper(ctx: Context, body: dict) -> dict:
    return web.demo_tamper(ctx.bundle_root, str(body.get("bundle", "")), ctx.safe)


def op_verify(ctx: Context, body: dict) -> dict:
    return web.demo_verify(ctx.bundle_root, str(body.get("bundle", "")), ctx.safe)


OPS: Dict[str, Callable[[Context, dict], dict]] = {
    "attack": op_attack,
    "agent": op_agent,
    "normal": op_normal,
    "scan": op_scan,
    "freeze": op_freeze,
    "tamper": op_tamper,
    "verify": op_verify,
}


def run_demo_op(ctx: Context, op: str, body: dict) -> Optional[dict]:
    """The answer for a service-backed operation, or None when the operation is unknown. One at a time."""
    with ctx.big:
        try:
            fn = OPS.get(op)
            if fn is not None:
                return fn(ctx, body)
        except OSError:
            return {"ok": False, "reason": "service not reachable"}
        except Exception as e:
            return {"ok": False, "reason": "error: " + type(e).__name__}
    return None


def run_arena_op(op: str, body: dict) -> dict:
    """The stateless sandbox (D-46): no service, no shared state, no Freeze."""
    from ..web import arena

    try:
        if op == "arena":
            return arena.run(str(body.get("text", "")), str(body.get("owner", "")))
        return arena.verify_chain(body.get("records"))
    except Exception as e:
        return {"ok": False, "reason": "error: " + type(e).__name__}
