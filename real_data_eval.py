"""Test the detector on REAL traffic: Numenta Anomaly Benchmark, AWS network bytes.

    python real_data_eval.py          # downloads the data (needs internet)

The first 15% of each series trains the model; labelled windows are never tuned on.
This tests one feature (incoming bytes), not the full live pipeline.
"""

import csv
import io
import json
import math
import statistics
import urllib.request
from datetime import datetime

from anomaly_detector import AnomalyDetector
from config import MIN_STD

BASE = "https://raw.githubusercontent.com/numenta/NAB/master/"
SERIES = [
    "realAWSCloudwatch/ec2_network_in_257a54.csv",
    "realAWSCloudwatch/ec2_network_in_5abac7.csv",
    "realAWSCloudwatch/iio_us-east-1_i-a2eb1cd9_NetworkIn.csv",
]


# Download one file from the benchmark.
def fetch(path):
    with urllib.request.urlopen(BASE + path, timeout=30) as response:
        return response.read().decode()


# Read a timestamp.
def parse(text):
    return datetime.fromisoformat(text.split(".")[0])


def score(flags, times, windows):
    """(windows detected, false alarm episodes) for one series."""
    inside = [any(a <= t <= b for a, b in windows) for t in times]
    found = sum(
        any(f and a <= t <= b for f, t in zip(flags, times, strict=True))
        for a, b in windows
    )
    false = sum(
        f and not inside[i] and (i == 0 or not flags[i - 1])
        for i, f in enumerate(flags)
    )
    return found, false


# Compare our detector with a simple rule.
def main():
    labels = json.loads(fetch("labels/combined_windows.json"))
    totals = {"our detector": [0, 0], "plain 3-sigma rule": [0, 0]}
    windows_total = 0
    for name in SERIES:
        rows = list(csv.DictReader(io.StringIO(fetch("data/" + name))))
        times = [parse(r["timestamp"]) for r in rows]
        values = [float(r["value"]) for r in rows]
        windows = [(parse(a), parse(b)) for a, b in labels.get(name, [])]
        cut = int(len(rows) * 0.15)
        model = AnomalyDetector(
            [{"bytes": math.log1p(v)} for v in values[:cut]],
            features=("bytes",),
            history_size=5,
            required_anomalies=3,
            min_std={"bytes": MIN_STD["bytes_out_per_s"]},
        )
        mean, std = statistics.mean(values[:cut]), statistics.pstdev(values[:cut])
        flags = {
            "our detector": [
                model.analyze("x", {"bytes": math.log1p(v)})["anomalous"]
                for v in values[cut:]
            ],
            "plain 3-sigma rule": [
                abs(v - mean) > 3 * (std or 1) for v in values[cut:]
            ],
        }
        windows_total += len(windows)
        for method, result in flags.items():
            found, false = score(result, times[cut:], windows)
            totals[method][0] += found
            totals[method][1] += false
    print(
        f"REAL data: {len(SERIES)} AWS network series, {windows_total} labelled anomalies"
    )
    for method, (found, false) in totals.items():
        print(f"  {method:<20} detected {found}/{windows_total}, false alarms {false}")


if __name__ == "__main__":
    main()
