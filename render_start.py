"""Hosted demo launcher (Render). Starts the guard service and the dashboard in one process tree.
Binds 0.0.0.0 on $PORT and accepts the host name Render gives in RENDER_EXTERNAL_HOSTNAME.
Demo only: no login, state is in a temp folder and resets on every restart. Tier H, same author."""
import os, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "src"))
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
from ovg.service import init_state          # noqa: E402
from ovg.dash import make_server            # noqa: E402

state = tempfile.mkdtemp(prefix="ovg-state-")
bundles = tempfile.mkdtemp(prefix="ovg-bundles-")
init_state(state)
svc = subprocess.Popen([sys.executable, "-W", "ignore", "-m", "ovg.cli.main", "guard-serve", "--state", state],
                       env={**os.environ, "PYTHONPATH": os.path.join(ROOT, "src")}, cwd=ROOT)
for _ in range(100):
    if os.path.exists(os.path.join(state, "guard.sock")):
        break
    time.sleep(0.1)
port = int(os.environ.get("PORT", "10000"))
hosts = [h for h in (os.environ.get("RENDER_EXTERNAL_HOSTNAME"), os.environ.get("OVG_PUBLIC_HOST")) if h]
srv = make_server(state, bundles, port, host="0.0.0.0", extra_hosts=hosts)
print("dashboard on 0.0.0.0:%d allowed hosts %s" % (srv.server_address[1], hosts), flush=True)
try:
    srv.serve_forever()
finally:
    svc.terminate()
