"""
PROJECT DOOMSDAY - THE MULTIVERSE PROTOCOL
AI-Based Network Anomaly Detection Engine

Install:
    pip install -r requirements.txt
Run:
    python anomaly_detector.py
"""

import argparse
import json
from collections import deque
from collections.abc import Mapping
from numbers import Integral, Real

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler


class AnomalyDetector:
    DEFAULT_FEATURES = (
        "latency",
        "packet_rate",
        "outbound_bytes",
        "failed_logins",
    )

    def __init__(
        self,
        normal_samples,
        features=None,
        anomaly_threshold=60,
        history_size=3,
        required_anomalies=2,
        min_training_samples=10,
        n_estimators=150,
        contamination="auto",
        score_quantile=0.01,
        reason_z_threshold=3.0,
        random_state=42,
        min_std=None,
    ):
        if (
            isinstance(anomaly_threshold, bool)
            or not isinstance(anomaly_threshold, Real)
            or not np.isfinite(anomaly_threshold)
            or not 0 <= anomaly_threshold <= 100
        ):
            raise ValueError("Anomaly threshold must be between 0 and 100.")

        for name, value in (
            ("history_size", history_size),
            ("required_anomalies", required_anomalies),
            ("min_training_samples", min_training_samples),
            ("n_estimators", n_estimators),
        ):
            if isinstance(value, bool) or not isinstance(value, Integral) or value < 1:
                raise ValueError(f"{name} must be a positive integer.")

        if required_anomalies > history_size:
            raise ValueError("Required anomalies cannot exceed history size.")

        if (
            isinstance(score_quantile, bool)
            or not isinstance(score_quantile, Real)
            or not np.isfinite(score_quantile)
            or not 0 < score_quantile < 0.5
        ):
            raise ValueError("Score quantile must be between 0 and 0.5.")

        if (
            isinstance(reason_z_threshold, bool)
            or not isinstance(reason_z_threshold, Real)
            or not np.isfinite(reason_z_threshold)
            or reason_z_threshold <= 0
        ):
            raise ValueError("Reason threshold must be positive.")

        if contamination != "auto":
            if (
                isinstance(contamination, bool)
                or not isinstance(contamination, Real)
                or not np.isfinite(contamination)
                or not 0 < contamination <= 0.5
            ):
                raise ValueError("Contamination must be 'auto' or between 0 and 0.5.")

        if isinstance(features, str):
            raise ValueError(
                "Features must be an iterable of feature names, not a string."
            )
        self.features = tuple(self.DEFAULT_FEATURES if features is None else features)
        if (
            not self.features
            or any(not isinstance(f, str) or not f.strip() for f in self.features)
            or len(set(self.features)) != len(self.features)
        ):
            raise ValueError("Features must be unique, non-empty strings.")

        if min_std is not None:
            if not isinstance(min_std, Mapping):
                raise TypeError(
                    "min_std must be a mapping of feature names to positive scales."
                )
            for feature, floor in min_std.items():
                if (
                    isinstance(floor, bool)
                    or not isinstance(floor, Real)
                    or not np.isfinite(floor)
                    or floor < 0
                ):
                    raise ValueError(
                        f"min_std[{feature!r}] must be a finite non-negative number."
                    )

        self.anomaly_threshold = float(anomaly_threshold)
        self.history_size = int(history_size)
        self.required_anomalies = int(required_anomalies)
        self.reason_z_threshold = float(reason_z_threshold)

        try:
            samples = list(normal_samples)
        except TypeError:
            raise TypeError(
                "Training data must be an iterable of metric dictionaries."
            ) from None

        if len(samples) < min_training_samples:
            raise ValueError(
                f"At least {min_training_samples} training samples are required."
            )

        X = np.vstack([self._extract_metrics(sample) for sample in samples])

        self.scaler = StandardScaler()
        self.scaler.fit(X)
        if min_std:  # floor the spread so a quiet baseline is not oversensitive
            self.scaler.scale_ = np.maximum(
                self.scaler.scale_, [min_std.get(f, 0) for f in self.features]
            )
        X_scaled = self.scaler.transform(X)

        self.model = IsolationForest(
            n_estimators=int(n_estimators),
            contamination=contamination,
            random_state=random_state,
            # Streaming scores are one observation at a time; a single
            # worker avoids parallel scheduling overhead on small baselines.
            n_jobs=1,
        )
        self.model.fit(X_scaled)

        training_scores = self.model.score_samples(X_scaled)
        self.typical_score = float(np.median(training_scores))
        self.lower_limit = float(np.quantile(training_scores, score_quantile))

        self.history = {}

    # Turn a metrics dictionary into numbers, rejecting bad input.
    def _extract_metrics(self, metrics):
        if not isinstance(metrics, Mapping):
            raise TypeError("Metrics must be a dictionary.")

        values = []
        for feature in self.features:
            if feature not in metrics:
                raise ValueError(f"Missing metric: {feature}")

            value = metrics[feature]
            if isinstance(value, (bool, np.bool_)):
                raise ValueError(f"{feature} must be numeric.")

            if not isinstance(value, (Real, np.number, str)):
                raise ValueError(f"Invalid value for {feature}.")

            try:
                value = float(value)
            except (TypeError, ValueError, OverflowError):
                raise ValueError(f"Invalid value for {feature}.") from None

            if not np.isfinite(value):
                raise ValueError(f"{feature} must be finite.")

            values.append(value)

        return np.asarray(values, dtype=float)

    # Score 0-100: the worse of the forest's and the statistical view.
    def _calculate_score(self, raw_score, z_scores):
        if self.typical_score > self.lower_limit:
            forest_score = np.interp(
                raw_score,
                [self.lower_limit, self.typical_score],
                [100, 0],
                left=100,
                right=0,
            )
        else:
            forest_score = 0.0

        max_deviation = float(np.max(np.abs(z_scores)))
        # The forest ignores size: a tiny wobble can look "isolated". Trust it only
        # when at least one measure is halfway to the statistical limit.
        if max_deviation < self.reason_z_threshold / 2:
            forest_score = 0.0
        deviation_score = np.interp(
            max_deviation,
            [self.reason_z_threshold, 4.0, 10.0],
            [40, 64, 100],
            left=0,
            right=100,
        )

        return float(np.clip(max(forest_score, deviation_score), 0, 100))

    # Score one reading; an alert needs several unusual readings, not one.
    def analyze(self, node_id, metrics):
        if not isinstance(node_id, str) or not node_id.strip():
            raise ValueError("Node ID must be a non-empty string.")

        node_id = node_id.strip()
        X = self._extract_metrics(metrics)
        X_scaled = self.scaler.transform(X.reshape(1, -1))

        raw_score = float(self.model.score_samples(X_scaled)[0])
        z_scores = (X - self.scaler.mean_) / self.scaler.scale_
        score = self._calculate_score(raw_score, z_scores)

        if node_id not in self.history:
            self.history[node_id] = deque(maxlen=self.history_size)

        current_anomaly = score > self.anomaly_threshold
        self.history[node_id].append(current_anomaly)
        anomaly_count = sum(self.history[node_id])
        confirmed = anomaly_count >= self.required_anomalies

        reasons = []
        unusual_indices = np.where(np.abs(z_scores) > self.reason_z_threshold)[0]
        unusual_indices = sorted(
            unusual_indices,
            key=lambda i: abs(z_scores[i]),
            reverse=True,
        )

        for index in unusual_indices:
            reasons.append(
                {
                    "metric": self.features[index],
                    "observed": round(float(X[index]), 2),
                    "normal_average": round(float(self.scaler.mean_[index]), 2),
                    "deviation": round(float(z_scores[index]), 2),
                    "direction": "above" if z_scores[index] > 0 else "below",
                }
            )

        if current_anomaly and not reasons:
            reasons.append(
                {
                    "metric": "combined_network_behaviour",
                    "observed": "Unusual",
                    "normal_average": "Normal baseline",
                    "deviation": None,
                    "direction": "unusual",
                }
            )

        return {
            "node": node_id,
            "score": round(score, 2),
            "anomalous": bool(confirmed),
            "current_anomaly": bool(current_anomaly),
            "anomaly_count": int(anomaly_count),
            "reasons": reasons,
        }


# Score readings from JSON files.
def main():
    parser = argparse.ArgumentParser(description="Score metrics against a baseline")
    parser.add_argument("baseline", help="JSON list of normal metric dictionaries")
    parser.add_argument("observed", help="JSON object: {node_id: [metrics, ...]}")
    parser.add_argument("--threshold", type=float, default=60)
    args = parser.parse_args()

    with open(args.baseline) as f:
        baseline = json.load(f)
    with open(args.observed) as f:
        observed = json.load(f)

    detector = AnomalyDetector(
        baseline, features=tuple(baseline[0]), anomaly_threshold=args.threshold
    )
    for node_id, readings in observed.items():
        for metrics in readings:
            print(json.dumps(detector.analyze(node_id, metrics)))


if __name__ == "__main__":
    main()
