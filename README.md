# Project Doomsday - Multiverse Defense System

## Virtual simulation (one laptop, one command)
    python simulate.py
Open http://localhost:8010 and use the token it prints. Invented devices and attacks.

## Setup (every device)
    python -m pip install -r requirements.txt
    Linux only, for isolation:  sudo apt install nftables

## Server (one laptop; admin/sudo helps ARP discovery but is not always required)
    $env:DOOMSDAY_TOKEN="<at least 32 random characters>"      # Linux: export
    python security.py cert <server-LAN-IP>
    python -m uvicorn server:app --host 0.0.0.0 --port 8000 --ssl-certfile cert.pem --ssl-keyfile key.pem
Open https://localhost:8000 (accept the self-signed certificate warning).
The certificate includes localhost and the supplied server LAN IP.

## Each device
On the device run `hostname`. On the server laptop (with DOOMSDAY_TOKEN set):

    python security.py token <that-hostname>

Copy cert.pem (never key.pem) to the device, then as admin:

    $env:DOOMSDAY_AGENT_TOKEN="<token printed above>"
    python agent.py --server <server-IP>:8000 --cafile cert.pem

For a screening-round demo, leave `--allow-isolation` and `--allow-stop` disabled.
The dashboard's simulated flood/theft/rogue buttons do not need those flags.
Only enable `--allow-isolation` in a disposable, authorized lab VM after testing
the emergency release path. Avoid `--allow-stop` in a live demo because it can
terminate real processes. Make a new certificate if the server IP changes.

## Baseline
The first 150 samples (about 5 minutes) train each device. Browse, stream and
download normally during that time. Delete baselines.json to retrain.
Use "false alarm" on the dashboard to teach the model that traffic was normal.

## Isolation
Blocks all traffic on that device except to the server. Auto-releases after 2 minutes.
Emergency undo, on the device:  python firewall.py release
The firewall action is intentionally opt-in and should be tested only in a lab VM.

## Limitations
- Traffic scoring and isolation need the agent. Other devices (phones, IoT) get
  scan-based alerts only: new device, newly opened port.
- Links are "gateway" (assumed path via the router) or "traffic" (a connection an
  agent observed). Physical wiring needs a managed switch (SNMP/LLDP).
- The certificate is self-signed, for demo use.
- `python benchmark.py` measures accuracy on SYNTHETIC traffic only.

Only monitor networks and devices you own or have permission to test.

## Dashboard (React)
The built files are in static/, so the server works without Node.js.
To change the UI (Node 18+):

    cd frontend
    npm ci
    npm run dev       # live reload; keep the backend running on port 8000
    npm run build     # writes to ../static

## Decisions, spread and history
- decision.py holds the rules. Severity = 0.7 x score + 10 per importance step + 2 per
  link (max 5). 70+ isolate (needs approval), 45+ investigate, else watch.
- Spread chances (0.7 traffic link, 0.3 gateway link) are assumptions, not measurements.
- A rogue program = not seen during the baseline and connected for 3 readings.
- history.db keeps incidents. `python evaluate.py` reports results of SIMULATED attacks.
- Delete baselines.json and processes.json to retrain.

## Extra sensors (agent flags)
    --watch <folder>   alert when 30+ files change between readings
    --decoy 2323       alert when any device connects to this unused port
Demo: `python demo_files.py <folder>`; from another device, `Test-NetConnection <ip> -Port 2323`.
On Windows, allow the decoy port inbound:
    netsh advfirewall firewall add rule name="doomsday-decoy" dir=in action=allow protocol=TCP localport=2323

## Public dataset
`python train_public.py <folder>` with the CIC-IDS2017 "MachineLearningCSV" files from
https://www.unb.ca/cic/datasets/ids-2017.html. These models are not used on live traffic.


## Screening-round validation notes
- `python -m pytest -q` runs the automated regression tests.
- `python -m compileall -q .` checks Python syntax.
- `python benchmark.py` evaluates synthetic traffic only; it is not a public
  benchmark and must not be presented as real-world accuracy.
- `python train_public.py <folder>` requires pandas (included in requirements).
- `/health` returns a minimal server liveness response.
- Agent telemetry is validated before it is used for model scoring.
- Unknown-program counters require consecutive observations; an absent process
  resets its counter.

## Verification
- `sudo tests/live_netns.sh` (Linux): server + 2 agents on a virtual network, including real
  firewall isolation and release. Needs nftables, iproute2 and iputils-ping. Not a Wi-Fi test.
- `python real_data_eval.py`: real AWS network traffic (Numenta Anomaly Benchmark). Last run:
  our detector 3/5 anomalies, 61 false alarms; plain 3-sigma rule 3/5, 55 false alarms.
  Ignoring the forest on tiny deviations cut false alarms from 181, but synthetic recall for
  small attacks fell (3x: 69% to 45%, 5x: 94% to 56%).
- Frontend: `cd frontend && npm ci && npm run build` (Node 20.19+).
