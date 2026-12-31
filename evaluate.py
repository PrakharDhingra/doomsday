"""Report detections, false alarms and time to detect from history.db.

    python evaluate.py

All attacks counted here are SIMULATED (the dashboard's simulate buttons).
"""

import os
import sqlite3
import statistics


def evaluate(rows):
    """rows: (ts, device, attack or None, flagged), ordered by device then time."""
    attacks, normal, false_alarms, seconds = [], 0, 0, 0.0
    last = {}
    for ts, device, attack, flagged in rows:
        p = last.get(device, {"ts": ts, "attack": None, "flagged": 0})
        gap = ts - p["ts"]
        if attack:
            if attack != p["attack"] or gap > 10:
                attacks.append({"kind": attack, "start": ts, "delay": None})
                p["current"] = attacks[-1]
            if flagged and p["current"]["delay"] is None:
                p["current"]["delay"] = ts - p["current"]["start"]
        else:  # a flag still lingering from an attack is not a new false alarm
            normal += 1
            seconds += gap if gap <= 10 else 0
            false_alarms += bool(flagged and not p["flagged"])
        last[device] = {**p, "ts": ts, "attack": attack, "flagged": flagged}
    return attacks, normal, false_alarms, seconds / 3600


# Print the report from the saved readings.
def main():
    if not os.path.exists("history.db"):
        raise SystemExit("No history.db yet. Run the server and an agent first.")
    db = sqlite3.connect("history.db")
    attacks, normal, false_alarms, hours = evaluate(
        db.execute("SELECT ts,device,attack,flagged FROM samples ORDER BY device,ts")
    )
    print("EVALUATION (all attacks are SIMULATED)")
    for kind in sorted({a["kind"] for a in attacks}):
        group = [a for a in attacks if a["kind"] == kind]
        found = [a["delay"] for a in group if a["delay"] is not None]
        delay = (
            f", median time to detect {statistics.median(found):.1f}s" if found else ""
        )
        print(f"  {kind}: detected {len(found)} of {len(group)}{delay}")
    if not attacks:
        print("  No simulated attacks recorded yet.")
    print(f"  Normal readings: {normal} ({hours * 60:.1f} minutes)")
    print(f"  False alarms: {false_alarms}")
    found = sum(a["delay"] is not None for a in attacks)
    if attacks:
        print(f"  Attack recall: {found / len(attacks):.0%}")
    if found + false_alarms:
        print(f"  Alert precision: {found / (found + false_alarms):.0%}")


if __name__ == "__main__":
    main()
