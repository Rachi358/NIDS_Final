# models/train_supervised_model.py

import os
import logging
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report,
    accuracy_score,
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score
)
from joblib import dump

# Optional: XGBoost
try:
    from xgboost import XGBClassifier
    HAS_XGBOOST = True
except ImportError:
    HAS_XGBOOST = False

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("NIDS.train")

# -------------------------------
# 1. Load Dataset

DATA_PATH = os.path.join("dataset", "Week_filtered.csv")

logger.info("Loading dataset from %s...", DATA_PATH)
df = pd.read_csv(DATA_PATH)

# -------------------------------
# 2. Clean Dataset

logger.info("Cleaning dataset...")
df = df.replace([np.inf, -np.inf], np.nan)
df = df.dropna()

# -------------------------------
# 3. Feature Selection

FEATURE_COLUMNS = [
    'Destination Port',
    'Flow Duration',
    'Total Fwd Packets',
    'Total Backward Packets',
    'Total Length of Fwd Packets',
    'Total Length of Bwd Packets',
    'Flow Bytes/s',
    'Flow Packets/s',
    'SYN Flag Count',
    'ACK Flag Count',
    'FIN Flag Count',
    'Packet Length Mean',
    'Packet Length Std',
    'Idle Mean',
    'Active Mean'
]

TARGET_COLUMN = 'Label'

missing_cols = [col for col in FEATURE_COLUMNS if col not in df.columns]
if missing_cols:
    raise ValueError(f"Missing columns in dataset: {missing_cols}")

logger.info("All required features found.")

# Strip whitespace from labels if present
df[TARGET_COLUMN] = df[TARGET_COLUMN].str.strip()

# -------------------------------
# 4. Prepare Data

X = df[FEATURE_COLUMNS]
y = df[TARGET_COLUMN]

logger.info("Label Distribution:")
for label, count in y.value_counts().items():
    logger.info("  %s: %d", label, count)

# -------------------------------
# 5. Train-Test Split

X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

# -------------------------------
# 6. Feature Scaling (StandardScaler)

logger.info("Fitting StandardScaler...")
scaler = StandardScaler()
X_train_scaled = pd.DataFrame(
    scaler.fit_transform(X_train),
    columns=FEATURE_COLUMNS,
    index=X_train.index
)
X_test_scaled = pd.DataFrame(
    scaler.transform(X_test),
    columns=FEATURE_COLUMNS,
    index=X_test.index
)

# Save scaler
SCALER_PATH = os.path.join("models", "scaler.pkl")
dump(scaler, SCALER_PATH)
logger.info("Scaler saved at %s", SCALER_PATH)

# Encode labels for XGBoost (needs numeric targets)
from sklearn.preprocessing import LabelEncoder
le = LabelEncoder()
y_train_enc = le.fit_transform(y_train)
y_test_enc = le.transform(y_test)

# -------------------------------
# 7. Define Models

models = {}

# RandomForest (works fine on unscaled data, but we use scaled for consistency)
models["RandomForest"] = RandomForestClassifier(
    n_estimators=200,
    random_state=42,
    n_jobs=-1
)

# XGBoost
if HAS_XGBOOST:
    models["XGBoost"] = XGBClassifier(
        n_estimators=200,
        max_depth=8,
        learning_rate=0.1,
        random_state=42,
        n_jobs=-1,
        use_label_encoder=False,
        eval_metric="mlogloss"
    )

# Neural Network (MLPClassifier)
models["NeuralNetwork"] = MLPClassifier(
    hidden_layer_sizes=(128, 64, 32),
    activation="relu",
    solver="adam",
    max_iter=300,
    random_state=42,
    early_stopping=True,
    validation_fraction=0.1
)

# -------------------------------
# 8. Train & Evaluate All Models

results = []

for name, model in models.items():
    logger.info("=" * 60)
    logger.info("Training %s...", name)

    # XGBoost and NeuralNetwork need encoded (numeric) labels
    if name in ("XGBoost", "NeuralNetwork"):
        model.fit(X_train_scaled, y_train_enc)
        preds_enc = model.predict(X_test_scaled)
        preds = le.inverse_transform(preds_enc)
    else:
        model.fit(X_train_scaled, y_train)
        preds = model.predict(X_test_scaled)

    accuracy = accuracy_score(y_test, preds)
    precision = precision_score(y_test, preds, average="weighted", zero_division=0)
    recall = recall_score(y_test, preds, average="weighted", zero_division=0)
    f1 = f1_score(y_test, preds, average="weighted", zero_division=0)

    results.append({
        "Model": name,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1 Score": f1
    })

    logger.info("%s — Accuracy: %.4f  Precision: %.4f  Recall: %.4f  F1: %.4f",
                name, accuracy, precision, recall, f1)

    logger.info("Classification Report:\n%s", classification_report(y_test, preds, zero_division=0))

    # Save model
    model_filename = {
        "RandomForest": "rf_nids_model.pkl",
        "XGBoost": "xgb_nids_model.pkl",
        "NeuralNetwork": "nn_nids_model.pkl"
    }[name]

    model_path = os.path.join("models", model_filename)
    dump(model, model_path)
    logger.info("Model saved at %s", model_path)

# -------------------------------
# 9. Comparison Summary

logger.info("=" * 60)
logger.info("MODEL COMPARISON SUMMARY")
logger.info("%-20s %-12s %-12s %-12s %-12s", "Model", "Accuracy", "Precision", "Recall", "F1 Score")
logger.info("-" * 68)
for r in results:
    logger.info(
        "%-20s %-12.4f %-12.4f %-12.4f %-12.4f",
        r["Model"], r["Accuracy"], r["Precision"], r["Recall"], r["F1 Score"]
    )

# -------------------------------
# 10. Feature Importance (RandomForest)

rf_model = models["RandomForest"]
logger.info("\nRandomForest Feature Importance:")
importances = rf_model.feature_importances_

for feature, importance in sorted(
    zip(FEATURE_COLUMNS, importances),
    key=lambda x: x[1],
    reverse=True
):
    logger.info("  %-35s %.4f", feature, importance)

logger.info("\nTraining complete! All models and scaler saved to models/")