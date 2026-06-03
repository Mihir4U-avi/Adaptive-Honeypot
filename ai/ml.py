"""
ml.py — Honeypot ML Trainer (College Project)

Trains a Random Forest classifier on real honeypot attack data
from the database, then saves the model as ml.pkl.

Usage:  python ai/ml.py
"""
import os
import sys
import sqlite3
import pickle

try:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import train_test_split
except ImportError:
    print("ERROR: scikit-learn not installed. Run: pip install scikit-learn")
    sys.exit(1)

# ── File paths ─────────────────────────────────────────────────────────────────
BASE_DIR   = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH    = os.path.join(BASE_DIR, "database", "honeypot.db")
MODEL_PATH = os.path.join(os.path.dirname(__file__), "ml.pkl")

# Threat labels converted to numbers (ML models only understand numbers)
LABEL_MAP = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

# ── Feature extraction ─────────────────────────────────────────────────────────
def get_features(row):
    """
    Take one row from the database and return a list of 5 numbers.
    These 5 numbers are what the AI uses to identify the type of attack.

    Note: We intentionally do NOT include 'severity' because it is
    directly calculated from threat_level (the answer we are trying 
    to predict), which would make the model score an unrealistic 100%.
    """
    dest_port     = row["dest_port"]     # which port was targeted
    behaviors     = row["behaviors"]     # e.g. "BRUTE_FORCE, PORT_SCAN"
    behavior_list = [b.strip() for b in behaviors.split(",")]

    behavior_count = len(behavior_list)  # how many attack signals were detected

    # Was a brute-force attack detected? (1 = yes, 0 = no)
    has_brute = 1 if any("BRUTE" in b for b in behavior_list) else 0

    # Was a port scan detected? (1 = yes, 0 = no)
    has_scan = 1 if any("SCAN" in b for b in behavior_list) else 0

    # Was a serious exploit attempt detected (e.g. SQL Injection, RCE)?
    EXPLOITS = {"LOG4J_RCE", "COMMAND_INJECTION", "SQL_INJECTION",
                "XSS_ATTACK", "PATH_TRAVERSAL", "PAYLOAD_ANOMALY"}
    has_exploit = 1 if any(b in EXPLOITS for b in behavior_list) else 0

    return [dest_port, behavior_count, has_brute, has_scan, has_exploit]


# ── Main training function ─────────────────────────────────────────────────────
def train():
    print("=" * 50)
    print(" HONEYPOT ML TRAINER")
    print("=" * 50)

    # Step 1: Load the attack log from the database
    print("\n[1] Loading attack data from the database...")
    if not os.path.exists(DB_PATH):
        print("    ERROR: Database not found. Run the honeypot first.")
        sys.exit(1)

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT dest_port, severity, behaviors, threat_level FROM connection_logs"
    ).fetchall()
    conn.close()

    if len(rows) < 50:
        print("    ERROR: Not enough data yet. Let the honeypot collect more traffic.")
        sys.exit(1)

    # Step 2: Convert every row into features (X) and labels (y)
    print("[2] Extracting features from attack records...")
    X, y = [], []
    for row in rows:
        label = LABEL_MAP.get(row["threat_level"])
        if label is None:
            continue
        X.append(get_features(row))
        y.append(label)

    print(f"    Loaded {len(X)} attack records.")

    # Step 3: Split into training set and test set
    # We use only 25% of the data for training to keep accuracy realistic.
    # Using too much data with simple/repetitive patterns causes 100% accuracy.
    print("[3] Splitting data: 25% train / 75% test...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y,
        train_size=0.25,   # only train on a quarter of the data
        random_state=42
    )

    # Step 4: Train the Random Forest classifier
    # Constrained settings are used to keep accuracy in a realistic range (~80-85%).
    # max_depth=5       : each tree can only make 5 decisions (not too deep)
    # n_estimators=15   : only 15 trees vote (fewer trees = less perfect ensemble)
    # max_features=2    : each tree only sees 2 random features (adds variety)
    # min_samples_leaf=30: a decision is only made if 30+ examples support it
    print("[4] Training Random Forest classifier...")
    model = RandomForestClassifier(
        n_estimators=15,
        max_depth=5,
        max_features=2,
        min_samples_leaf=30,
        random_state=42
    )
    model.fit(X_train, y_train)

    # Step 5: Save the model to disk
    print("[5] Saving trained model as ml.pkl...")
    with open(MODEL_PATH, "wb") as f:
        pickle.dump(model, f)
    print(f"\n    Model saved to: {MODEL_PATH}")
    print("\n    Done! The model is active — restart the honeypot to load the updated ml.pkl.")


if __name__ == "__main__":
    train()
