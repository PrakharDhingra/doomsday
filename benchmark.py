"""Accuracy of the detector on SYNTHETIC traffic (not real attacks).

python benchmark.py
"""

import math

import numpy as np

from anomaly_detector import AnomalyDetector
from config import FEATURES, MIN_STD

NORMAL = {"packets_per_s": 120, "bytes_out_per_s": 20000, "connections": 25}
ATTACKS = {"flood": ("packets_per_s", "connections"), "theft": ("bytes_out_per_s",)}


# One made-up reading, optionally with some measures inflated.
def reading(rng, boost=(), factor=1):
    return {
        f: math.log1p(NORMAL[f] * rng.lognormal(0, 0.5) * (factor if f in boost else 1))
        for f in FEATURES
    }


# Precision, recall and false alarm rate for one attack size.
def run(factor, seeds=range(3)):
    tp = fp = fn = tn = 0
    for seed in seeds:
        rng = np.random.default_rng(seed)
        model = AnomalyDetector(
            [reading(rng) for _ in range(150)],
            features=FEATURES,
            history_size=5,
            required_anomalies=3,
            min_std=MIN_STD,
        )
        for boost in [(), *ATTACKS.values()]:
            model.history.clear()
            flags = [
                model.analyze("x", reading(rng, boost, factor))["anomalous"]
                for _ in range(50)
            ][5:]
            if boost:
                tp, fn = tp + sum(flags), fn + len(flags) - sum(flags)
            else:
                fp, tn = fp + sum(flags), tn + len(flags) - sum(flags)
    precision = tp / (tp + fp) if tp + fp else 0
    return precision, tp / (tp + fn), fp / (fp + tn)


if __name__ == "__main__":
    print("SYNTHETIC benchmark, 3 random runs")
    print("attack size   precision   recall   false positive rate")
    for factor in (3, 5, 10, 30):
        p, r, f = run(factor)
        print(f"{factor:>6}x      {p:8.1%}  {r:7.1%}  {f:10.1%}")
