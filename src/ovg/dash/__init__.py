"""Dashboard server (spec 17.3). Explanation, not enforcement. Standard library only, binds 127.0.0.1.
DB-1 task page: preview in plain words (service preview, no signing) and submit (a client call to the service).
DB-2 incident list and DB-3 evidence panel: the panel from ovg.panel for a bundle under the bundle root, re-derived by the verifier
on every request. If the verifier fails it shows NOT RE-DERIVED (DB-7).
DB-4 management page: freeze state and pending changes from the service status. No action buttons: actions go to the admin path.
DB-5 there is no route that changes a decision, a contract clause or a policy. Only POST /task/preview and POST /task/submit exist.
DB-6 a response is refused if it contains a registered plaintext handed to the server at start (a self-check, not a scan of the world).
Limits (D-31): no login, localhost only, no TLS. Judge keys come from files beside the bundle, so the verification is not independent.
Nobody has looked at it in a browser other than the author, and the appendix has no dashboard test."""

from .context import COMPRESSIBLE, MAX_BODY, NAME_OK, SECURITY_HEADERS
from .server import make_server

__all__ = ["COMPRESSIBLE", "MAX_BODY", "NAME_OK", "SECURITY_HEADERS", "make_server"]
