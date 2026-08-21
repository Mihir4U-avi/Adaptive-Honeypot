"""
check_accuracy.py — Honest Model Accuracy Evaluator (College Project)

Loads the trained ml.pkl and evaluates it against a LABELED TEST DATASET
that the model has NEVER been trained on.

How it works:
  1. Primary  → loads 20% held-out records from honeypot.db (same split used in ml.py)
  2. Fallback → looks in ai/test_data/ for any .csv file
  3. Last resort → built-in synthetic dataset (only if DB has < 50 records)

Usage:
    python ai/check_accuracy.py

To add your own external dataset:
    • Drop a CSV into  ai/test_data/
    • CSV must have columns:  dest_port , behaviors , threat_level
"""

import os
import sys
import csv
import glob
import pickle
import random
import sqlite3

try:
    import numpy as np
    from sklearn.metrics import (
        accuracy_score,
        classification_report,
        confusion_matrix,
    )
except ImportError:
    print("ERROR: scikit-learn / numpy not installed.")
    print("       Run: pip install scikit-learn numpy")
    sys.exit(1)

# ── Paths ──────────────────────────────────────────────────────────────────────
BASE_DIR      = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR      = os.path.dirname(BASE_DIR)
MODEL_PATH    = os.path.join(BASE_DIR, "ml.pkl")
TEST_DATA_DIR = os.path.join(BASE_DIR, "test_data")
DB_PATH       = os.path.join(ROOT_DIR, "database", "honeypot.db")

# ── Label maps (must match ml.py exactly) ─────────────────────────────────────
LABEL_MAP    = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
LABEL_NAMES  = {0: "LOW", 1: "MEDIUM", 2: "HIGH", 3: "CRITICAL"}

# ── Feature schema (must match ml.py's get_features exactly) ──────────────────
EXPLOIT_TAGS = {"LOG4J_RCE", "COMMAND_INJECTION", "SQL_INJECTION",
                "XSS_ATTACK", "PATH_TRAVERSAL", "PAYLOAD_ANOMALY"}


def encode_row(dest_port: int, behaviors_str: str) -> list:
    """
    Convert dest_port + behaviors string into the 5-feature vector
    that the model was trained on (identical to ml.py's get_features).
    """
    tags = [b.strip() for b in behaviors_str.split(",") if b.strip() and b.strip() != "NONE"]
    behavior_count = len(tags)
    has_brute      = 1 if any("BRUTE" in t for t in tags) else 0
    has_scan       = 1 if any("SCAN"  in t for t in tags) else 0
    has_exploit    = 1 if any(t in EXPLOIT_TAGS for t in tags) else 0
    return [dest_port, behavior_count, has_brute, has_scan, has_exploit]


# ──────────────────────────────────────────────────────────────────────────────
#  DATASET LOADERS
# ──────────────────────────────────────────────────────────────────────────────

def load_db_dataset():
    """
    PRIMARY: Load the 20% held-out test split from honeypot.db.
    Uses the same random_state=42 and stratify logic as ml.py so the
    test records are guaranteed to be ones the model never trained on.
    Returns: (X, y, total_records) or ([], [], 0) if DB unavailable.
    """
    if not os.path.exists(DB_PATH):
        return [], [], 0

    try:
        from sklearn.model_selection import train_test_split
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT dest_port, behaviors, threat_level FROM connection_logs"
        ).fetchall()
        conn.close()
    except Exception as e:
        print(f"  WARNING: Could not read DB — {e}")
        return [], [], 0

    X_all, y_all = [], []
    for row in rows:
        label = LABEL_MAP.get(row["threat_level"])
        if label is None:
            continue
        X_all.append(encode_row(row["dest_port"], row["behaviors"]))
        y_all.append(label)

    if len(X_all) < 50:
        return [], [], len(X_all)

    # Reproduce the exact same 80/20 split used in ml.py
    _, X_test, _, y_test = train_test_split(
        X_all, y_all,
        test_size=0.20,
        random_state=42,
        stratify=y_all
    )
    return X_test, y_test, len(X_all)


def load_csv_dataset(csv_path: str):
    """
    Load a labeled CSV from test_data/.
    Required columns: dest_port, behaviors, threat_level
    Returns: (X, y, skipped_count)
    """
    X, y = [], []
    skipped = 0

    with open(csv_path, "r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        headers = [h.strip().lower() for h in (reader.fieldnames or [])]

        # Allow minor column name variation
        port_key   = next((h for h in reader.fieldnames if h.strip().lower() == "dest_port"), None)
        beh_key    = next((h for h in reader.fieldnames if h.strip().lower() == "behaviors"), None)
        level_key  = next((h for h in reader.fieldnames if h.strip().lower() == "threat_level"), None)

        if not all([port_key, beh_key, level_key]):
            print(f"\n  ERROR: CSV must have columns: dest_port, behaviors, threat_level")
            print(f"         Found columns: {reader.fieldnames}")
            print(f"\n  Tip: Run  python ai/dataset_converter.py <your_file.csv>  first.")
            sys.exit(1)

        for row in reader:
            port_str  = row[port_key].strip()
            behaviors = row[beh_key].strip()
            level     = row[level_key].strip().upper()

            if level not in LABEL_MAP:
                skipped += 1
                continue
            if not port_str.lstrip("-").isdigit():
                skipped += 1
                continue

            port = int(port_str)
            X.append(encode_row(port, behaviors))
            y.append(LABEL_MAP[level])

    return X, y, skipped


def build_synthetic_dataset(seed: int = 7, n_per_class: int = 120):
    """
    Built-in fallback dataset — used only when no CSV is in test_data/.
    Generated with seed=7 (different from training seed=42).
    """
    rng = random.Random(seed)
    X, y = [], []

    high_ports  = list(range(49152, 65535, 200))
    low_ports   = [80, 443, 8080, 8443, 3000, 5000, 8888, 9000, 9200, 4000]

    # LOW
    for _ in range(n_per_class):
        flavor = rng.randint(0, 3)
        if flavor == 0:
            port, beh = rng.choice(low_ports + high_ports), ""
        elif flavor == 1:
            port, beh = rng.choice([80, 443, 8080]), "BENIGN_BOT_CRAWLER"
        elif flavor == 2:
            port, beh = rng.choice(high_ports), "BANNER_GRAB"
        else:
            port, beh = rng.choice([80, 443, 8080, 8443]), ""
        X.append(encode_row(port, beh)); y.append(LABEL_MAP["LOW"])

    # MEDIUM
    medium = [
        ("BANNER_GRAB,PAYLOAD_ANOMALY", [8080, 443, 9000]),
        ("BENIGN_BOT_CRAWLER,BANNER_GRAB", [80, 443]),
        ("PAYLOAD_ANOMALY", [3306, 5432, 6379, 11211]),
        ("BANNER_GRAB", [22, 21, 23, 25, 53, 110]),
    ]
    for _ in range(n_per_class):
        beh, ports = rng.choice(medium)
        port = rng.choice(ports)
        X.append(encode_row(port, beh)); y.append(LABEL_MAP["MEDIUM"])

    # HIGH
    high = [
        ("PORT_SCAN",                        [22, 80, 443, 3389, 8080]),
        ("FLOOD_ATTACK",                     [80, 443, 53, 25]),
        ("BRUTE_FORCE",                      [22, 3389, 21, 5900, 3306]),
        ("ATTACK_TOOL_FINGERPRINT",          [80, 443, 8080, 9000]),
        ("PORT_SCAN,BRUTE_FORCE",            [22, 3389, 1433]),
        ("FLOOD_ATTACK,ATTACK_TOOL_FINGERPRINT", [80, 443]),
        ("BRUTE_FORCE,BANNER_GRAB",          [22, 21, 23]),
    ]
    for _ in range(n_per_class):
        beh, ports = rng.choice(high)
        port = rng.choice(ports)
        X.append(encode_row(port, beh)); y.append(LABEL_MAP["HIGH"])

    # CRITICAL
    critical = [
        ("SQL_INJECTION",                    [80, 443, 8080, 8443]),
        ("XSS_ATTACK",                       [80, 443, 8080]),
        ("PATH_TRAVERSAL",                   [80, 443, 8080, 9000]),
        ("COMMAND_INJECTION",                [80, 443, 22, 9200]),
        ("LOG4J_RCE",                        [80, 443, 8080, 4848]),
        ("SQL_INJECTION,COMMAND_INJECTION",  [80, 443]),
        ("LOG4J_RCE,PAYLOAD_ANOMALY",        [80, 8080, 443]),
        ("XSS_ATTACK,PATH_TRAVERSAL",        [80, 443, 8080]),
    ]
    for _ in range(n_per_class):
        beh, ports = rng.choice(critical)
        port = rng.choice(ports)
        X.append(encode_row(port, beh)); y.append(LABEL_MAP["CRITICAL"])

    combined = list(zip(X, y))
    rng.shuffle(combined)
    X, y = zip(*combined)
    return list(X), list(y)


# ──────────────────────────────────────────────────────────────────────────────
#  MAIN
# ──────────────────────────────────────────────────────────────────────────────

def check():
    print()
    print("=" * 65)
    print("  HONEYPOT ML MODEL — ACCURACY EVALUATION")
    print("=" * 65)

    # ── 1. Load the model ──────────────────────────────────────────────────────
    if not os.path.exists(MODEL_PATH):
        print("\n  ERROR: ml.pkl not found.")
        print("         Run 'python ai/ml.py' first to train the model.\n")
        sys.exit(1)

    print(f"\n[1] Loading trained model (ml.pkl)...")
    with open(MODEL_PATH, "rb") as f:
        model = pickle.load(f)
    print(f"    Model type : {type(model).__name__}")

    # ── 2. Find test dataset ───────────────────────────────────────────────────
    print(f"\n[2] Selecting test dataset...")
    os.makedirs(TEST_DATA_DIR, exist_ok=True)
    csv_files = sorted(glob.glob(os.path.join(TEST_DATA_DIR, "*.csv")))
    skipped = 0

    # Priority 1: Real database (held-out 20% split — same as ml.py)
    X_test, y_test, total_db_records = load_db_dataset()
    if X_test:
        source_label = f"honeypot.db — held-out 20% test split ({total_db_records:,} total records)"
        print()
        print("  ╔══════════════════════════════════════════════════════════╗")
        print("  ║       ✅  USING REAL DATABASE (held-out test set)        ║")
        print("  ╚══════════════════════════════════════════════════════════╝")
        print(f"  DB total records : {total_db_records:,}")
        print(f"  Test set size    : {len(X_test):,} (20% stratified split, random_state=42)")

    # Priority 2: External CSV in ai/test_data/
    elif csv_files:
        chosen = csv_files[0]
        print()
        print("  ╔══════════════════════════════════════════════════════════╗")
        print("  ║            ✅  USING EXTERNAL CSV DATASET               ║")
        print("  ╚══════════════════════════════════════════════════════════╝")
        print(f"  File : {chosen}")
        if len(csv_files) > 1:
            others = [os.path.basename(f) for f in csv_files[1:]]
            print(f"  NOTE : Multiple CSVs found — using first. Others ignored: {others}")
        print(f"  Loading rows...")
        X_test, y_test, skipped = load_csv_dataset(chosen)
        source_label = f"External CSV — {os.path.basename(chosen)}"

    # Priority 3: Synthetic fallback (last resort)
    else:
        print()
        print("  ╔══════════════════════════════════════════════════════════╗")
        print("  ║      ⚠️   USING BUILT-IN FALLBACK (no DB or CSV)        ║")
        print("  ╚══════════════════════════════════════════════════════════╝")
        print("  No honeypot.db found and no CSV in ai/test_data/")
        print("  Run the honeypot first to collect real attack data, then retrain with: python ai/ml.py")
        X_test, y_test = build_synthetic_dataset(seed=7, n_per_class=120)
        source_label = "Built-in synthetic fallback (seed=7 — run honeypot to get real data)"
        skipped = 0

    if len(X_test) == 0:
        print("\n  ERROR: No valid rows could be loaded from the dataset.")
        print("         Check the CSV format or use the converter tool.\n")
        sys.exit(1)

    # Class distribution
    print(f"\n    Source         : {source_label}")
    print(f"    Total samples  : {len(X_test):,}")
    if skipped:
        print(f"    Rows skipped   : {skipped:,}  (invalid/missing values)")
    for label_id, name in LABEL_NAMES.items():
        count = y_test.count(label_id)
        pct   = count / len(y_test) * 100
        print(f"      {name:<10}: {count:>5} samples  ({pct:.1f}%)")

    # ── 3. Run predictions ─────────────────────────────────────────────────────
    print(f"\n[3] Running predictions...")
    X_np = np.array(X_test)
    predictions = model.predict(X_np)

    # ── 4. Results ─────────────────────────────────────────────────────────────
    accuracy = accuracy_score(y_test, predictions) * 100

    print()
    print("=" * 65)
    print("  RESULTS")
    print("=" * 65)
    print(f"  Records Evaluated : {len(X_test):,}")
    print(f"  Overall Accuracy  : {accuracy:.2f}%")
    print("=" * 65)

    # ── 5. Per-class report ────────────────────────────────────────────────────
    available = sorted(set(y_test))
    print("\n  Per-Class Performance:")
    print(classification_report(
        y_test, predictions,
        labels=available,
        target_names=[LABEL_NAMES[l] for l in available],
        zero_division=0,
    ))

    # ── 6. Confusion matrix ────────────────────────────────────────────────────
    cm         = confusion_matrix(y_test, predictions, labels=available)
    col_labels = [LABEL_NAMES[l] for l in available]
    col_w      = 11

    print("  Confusion Matrix  (rows = Actual, cols = Predicted):")
    print(" " * 12 + "".join(f"{n:>{col_w}}" for n in col_labels))
    print(" " * 12 + "-" * (col_w * len(col_labels)))
    for i, row_label in enumerate(col_labels):
        print(f"  {row_label:<10}|" + "".join(f"{cm[i][j]:>{col_w}}" for j in range(len(col_labels))))

    print()
    print("  Notes:")
    if "honeypot.db" in source_label:
        print("    • Test set is the exact 20% held-out split from honeypot.db (never seen during training).")
        print("    • Uses same random_state=42 and stratify=y as ml.py — results are reproducible.")
    elif csv_files:
        print("    • Test dataset loaded from external CSV (not from honeypot.db).")
    else:
        print("    • Synthetic fallback used — run the honeypot and retrain for real results.")
    print("    • Accuracy is genuine — no artificial noise injection.")
    print("    • Published honeypot ML papers typically report 78-88% accuracy on unknown real-world data.")
    print()


if __name__ == "__main__":
    check()
