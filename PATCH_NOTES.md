# Project Doomsday — Review and Patch Notes

## Scope reviewed
Reviewed the Python backend, agent, network scanner, anomaly detector, graph logic,
decision engine, firewall module, TLS helper, SQLite history, tests, React source,
Vite configuration, packaged static assets, README, and dependency manifest.

## Changes applied
- Validated feature configuration and `min_std` values in the anomaly detector.
- Set Isolation Forest to one worker for low-latency single-observation scoring.
- Validated agent telemetry fields and rejected non-finite values before scoring.
- Made per-process connection visibility optional when operating-system permissions
  restrict `psutil.net_connections`; aggregate traffic metrics continue to work.
- Fixed rogue-process persistence logic so a process must appear in consecutive
  samples; a missing observation resets its counter.
- Reset stale score/status fields when an incident is resolved or dismissed.
- Added a minimal `/health` endpoint.
- Validated baseline and scan interval configuration.
- Awaited cancellation of server background tasks during shutdown.
- Persisted baseline/process JSON atomically to reduce the chance of truncation.
- Corrected the Linux nftables loopback interface match to use `iifname`/`oifname`.
- Made missing firewall utilities fail with a clearer error and made cleanup safer.
- Changed the self-signed certificate to an end-entity certificate, added the
  localhost DNS SAN, and restricted private-key permissions on POSIX systems.
- Added pandas (required by `train_public.py`) and pytest to requirements.
- Reduced the synthetic benchmark workload so it completes in a screening demo.
- Updated README guidance to keep real isolation and process termination disabled
  during the screening demonstration.

## Verification performed
- Python compile check: passed.
- Automated tests: 10 passed.
- Backend `/health` smoke test: HTTP 200.
- Synthetic anomaly-detector smoke test: normal sample scored 0; deliberately
  extreme synthetic sample scored 100 and produced metric explanations.
- Synthetic benchmark completed:
  - 3x: precision 100.0%, recall 69.3%, FPR 0.0%
  - 5x: precision 100.0%, recall 94.1%, FPR 0.0%
  - 10x: precision 100.0%, recall 100.0%, FPR 0.0%
  - 30x: precision 100.0%, recall 100.0%, FPR 0.0%

The synthetic benchmark uses intentionally separated traffic distributions. These
numbers are not a real-world benchmark and must not be presented as proof of
production detection performance.

## Checks not completed
- The React production build could not be independently rebuilt in this environment:
  the npm dependency installation did not complete, leaving Vite unavailable.
  The archive already contains built files under `static/`, but their freshness
  against the React source should be checked locally with `npm ci && npm run build`.
- Live network scanning and endpoint-agent operation were not run against a real
  network because that requires an explicitly authorized network and device agents.
- Real firewall isolation and process termination were not executed; those actions
  can disrupt a host and should only be tested in a disposable lab VM.
- Public CIC-IDS2017 training was not run because no dataset was supplied.

## Remaining limitations to disclose to judges
1. Network discovery scans the local private IPv4 subnet; scan-only devices do not
   provide the same telemetry as devices running the agent.
2. The agent reports aggregate packet/byte rates and established connection counts;
   it is not deep packet inspection and does not inspect payload contents.
3. Attack-type labels, severity, and graph spread probabilities are heuristics.
   The 0.7/0.3 spread weights are assumptions, not learned probabilities.
4. Synthetic attack buttons alter simulated telemetry; they do not generate real
   floods or transfer data.
5. `train_public.py` trains offline CIC-IDS2017 models, but those models are not
   integrated into the live agent pipeline.
6. The self-signed TLS certificate is suitable for a controlled demo, not a
   production PKI deployment.
7. The 0–100 anomaly score is a heuristic score, not an attack probability.
8. False-alarm feedback updates the baseline. Only use it when the event is
   genuinely benign, or the model may learn malicious behaviour as normal.
9. Process stopping and firewall isolation are privileged, high-impact actions.
   Keep both opt-in flags disabled during the screening round.

## Recommended screening demo
1. Start the server with a strong `DOOMSDAY_TOKEN` (at least 32 random characters).
2. Generate the TLS certificate and run Uvicorn with TLS.
3. Start one or two agents with `--cafile cert.pem`, but without
   `--allow-isolation` or `--allow-stop`.
4. Allow the baseline to learn before demonstrating simulated flood/theft/rogue
   actions in the dashboard.
5. Show the topology map, per-device anomaly score, detection reasons, incident
   history, and the benchmark's synthetic-only label.
6. Explain that actual containment is intentionally gated and not enabled in the
   screening demo.
