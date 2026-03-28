"""
train_lgbm.py — LightGBM synthetic training script.
Generates feature vectors from realistic DFIR heuristics and trains a binary classifier.

Usage (inside container):
  docker compose exec backend python train_lgbm.py
"""
import random
import pickle
import logging
from pathlib import Path

logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
logger = logging.getLogger(__name__)

try:
    import lightgbm as lgb
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import accuracy_score, classification_report
except ImportError as e:
    logger.error(f"Missing dependency: {e}. Ensure lightgbm and scikit-learn are installed.")
    raise SystemExit(1)

random.seed(42)

# Feature order must match ai_engine.py score_process() feature vector
# [threads, handles, rwx_segments, has_network, has_injection, capa_count, parent_suspicious]

def _benign_sample() -> list:
    return [
        random.randint(5, 80),    # threads — normal range for system processes
        random.randint(50, 800),  # handles — legitimate processes hold many handles
        0,                        # rwx_segments — benign processes have no RWX memory
        random.randint(0, 1),     # has_network — some benign procs use network
        0,                        # has_injection — no injection
        random.randint(0, 2),     # capa_count — minimal ATT&CK capabilities
        0,                        # parent_suspicious — normal ancestry
    ]

def _malicious_sample() -> list:
    return [
        random.randint(1, 8),     # threads — injected payloads often thin
        random.randint(0, 50),    # handles — limited handle count
        random.randint(1, 10),    # rwx_segments — RWX pages from malfind
        random.randint(0, 1),     # has_network — C2 comms
        1,                        # has_injection — always injected
        random.randint(3, 20),    # capa_count — multiple ATT&CK techniques
        random.randint(0, 1),     # parent_suspicious — may have suspicious parent
    ]

N = 1200
samples = []
labels = []

for _ in range(int(N * 0.6)):
    samples.append(_benign_sample())
    labels.append(0)

for _ in range(int(N * 0.4)):
    samples.append(_malicious_sample())
    labels.append(1)

# Shuffle
combined = list(zip(samples, labels))
random.shuffle(combined)
samples, labels = zip(*combined)

X_train, X_test, y_train, y_test = train_test_split(
    list(samples), list(labels), test_size=0.2, random_state=42, stratify=labels
)

train_data = lgb.Dataset(X_train, label=y_train,
    feature_name=["threads", "handles", "rwx_segments", "has_network",
                  "has_injection", "capa_count", "parent_suspicious"])
val_data = lgb.Dataset(X_test, label=y_test, reference=train_data)

params = {
    "objective": "binary",
    "metric": "binary_logloss",
    "num_leaves": 31,
    "learning_rate": 0.05,
    "feature_fraction": 0.9,
    "bagging_fraction": 0.8,
    "bagging_freq": 5,
    "verbose": -1,
}

logger.info("Training LightGBM classifier on synthetic DFIR feature vectors...")
model = lgb.train(
    params,
    train_data,
    num_boost_round=300,
    valid_sets=[val_data],
    callbacks=[lgb.early_stopping(30), lgb.log_evaluation(50)],
)

preds_raw = model.predict(X_test)
preds = [1 if p > 0.5 else 0 for p in preds_raw]
acc = accuracy_score(y_test, preds)

logger.info(f"\nClassification Report:\n{classification_report(y_test, preds, target_names=['benign', 'malicious'])}")
logger.info(f"Test accuracy: {acc:.4f} ({acc*100:.1f}%)")

model_path = Path("/app/models/lgbm.pkl")
model_path.parent.mkdir(parents=True, exist_ok=True)
with open(model_path, "wb") as f:
    pickle.dump(model, f)

logger.info(f"Model saved to {model_path}")
logger.info("Run 'lucy_engine.reload_models()' or restart the backend to apply.")
