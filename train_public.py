"""Evaluate on the public CIC-IDS2017 flow dataset (offline, separate from live agents).

    pip install pandas
    python train_public.py <folder with the MachineLearningCSV files>

Model 1: Isolation Forest, trained on BENIGN flows only (anomaly detection).
Model 2: Random Forest, names the attack category.
"""

import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report, precision_score, recall_score
from sklearn.model_selection import train_test_split


# Read and clean the dataset.
def load(folder, per_file=50000):
    frames = []
    for path in sorted(Path(folder).glob("*.csv")):
        frame = pd.read_csv(path, encoding="latin-1", low_memory=False)
        frame.columns = frame.columns.str.strip()
        frames.append(frame.sample(min(per_file, len(frame)), random_state=42))
    if not frames:
        sys.exit("No CSV files found in that folder.")
    data = pd.concat(frames, ignore_index=True)
    # the port would let a model memorise the test bed instead of behaviour
    data = data.drop(columns=["Destination Port"], errors="ignore")
    data = data.replace([np.inf, -np.inf], np.nan).dropna().drop_duplicates()
    counts = data["Label"].value_counts()
    return data[data["Label"].isin(counts[counts >= 20].index)]


# Train both models and print their scores.
def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    data = load(sys.argv[1])
    features = data.drop(columns="Label").select_dtypes("number")
    train_x, test_x, train_y, test_y = train_test_split(
        features, data["Label"], test_size=0.3, stratify=data["Label"], random_state=42
    )

    benign = train_x[train_y == "BENIGN"]
    forest = IsolationForest(random_state=42, n_jobs=-1).fit(benign)
    limit = np.quantile(forest.score_samples(benign), 0.05)  # 5% false alarm target
    flagged = forest.score_samples(test_x) < limit
    attack = test_y != "BENIGN"
    print(f"Test flows: {len(test_y)}, of which attacks: {attack.sum()}")
    print("\nModel 1: anomaly detection (Isolation Forest)")
    print(f"  precision {precision_score(attack, flagged, zero_division=0):.1%}")
    print(f"  recall    {recall_score(attack, flagged, zero_division=0):.1%}")
    print(f"  false positive rate {flagged[~attack.to_numpy()].mean():.1%}")

    model = RandomForestClassifier(
        n_estimators=100, class_weight="balanced", random_state=42, n_jobs=-1
    ).fit(train_x, train_y)
    print("\nModel 2: attack category (Random Forest)")
    print(classification_report(test_y, model.predict(test_x), zero_division=0))
    print("Note: a random split of one test bed; real networks will score lower.")


if __name__ == "__main__":
    main()
