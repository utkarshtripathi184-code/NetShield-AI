# NetShield AI dashboard

The dashboard is included in this repository. Follow the [local setup](README.md#run-the-dashboard-locally) to start the server.

## Use

- Overview: exact counts of saved classification records, benign records, flagged records, security alerts, classifications by class and the last 12 minutes of record activity.
- Detections/alerts: pages of saved records, current-page search, CSV export of matching current-page records.
- Live monitoring: choose an authorized interface (often en0 for Wi-Fi; verify on your Mac), start or stop, and check backend thread status.
- PCAP analysis: choose your existing sample.pcap or another authorized PCAP/PCAPNG file; inspect model classifications and confidence; export results.
- Refresh: polls the existing API and dashboard endpoints every 8 seconds while the page is visible.

## Technology

HTML structures the interface, CSS styles it, vanilla JavaScript uses fetch and FormData for JSON responses/file upload, FastAPI serves both frontend and API, SQLAlchemy gathers database counts, SQLite persists the results, and the original Scapy/XGBoost model pipeline processes network traffic.

## Important notes

- Keep the API bound to 127.0.0.1 (local demonstration). The original backend has no authentication.
- macOS capture requires appropriate BPF permissions; if capture fails, inspect Terminal. Never capture unauthorized traffic.
- Record counts are not unique network flows; live updates can generate multiple records for one flow. Model confidence does not establish true accuracy or an actual attack.
- Dashboard statistics come from the existing stored records. Naive database timestamps are interpreted as UTC, matching the original model's timestamp defaults.
- Stop live monitoring after the demonstration to limit database growth. Stop the server with Control+C. To return to the original entrypoint, run `python -m uvicorn src.api.app:app --host 127.0.0.1 --port 8000` from the project directory.
