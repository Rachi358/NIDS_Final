"""
scripts/train_model.py
-----------------------
Offline training script for the NIDS machine-learning classifier.

Trains three models on the CIC-IDS-2017 dataset (or any preprocessed CSV
that includes the feature columns below):

- **RandomForest**   (default runtime model, saved as ``rf_nids_model.pkl``)
- **XGBoost**        (optional, requires ``pip install xgboost``)
- **NeuralNetwork**  (MLPClassifier)

Also fits and saves a ``StandardScaler`` used at inference time.

Usage::

    python scripts/train_model.py

Outputs (written to ``models/``)::

    rf_nids_model.pkl
    xgb_nids_model.pkl   (only if xgboost is installed)
    nn_nids_model.pkl
    scaler.pkl
"""

import logging
import os
from pathlib import Path

import numpy as np
import pandas as pd
from joblib import dump
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import LabelEncoder, StandardScaler

# Optional XGBoost
try:
    from xgboost import XGBClassifier  # type: ignore[import]
    HAS_XGBOOST = True
except ImportError:
    HAS_XGBOOST = False

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("NIDS.train")

# ---------------------------------------------------------------------------
# Paths (relative to project root, not this script's directory)
# ---------------------------------------------------------------------------
_ROOT       = Path(__file__).resolve().parent.parent
DATA_PATH   = _ROOT / "dataset" / "Week_filtered.csv"
MODELS_DIR  = _ROOT / "models"
MODELS_DIR.mkdir(exist_ok=True)

# ---------------------------------------------------------------------------
# Feature columns (must match the runtime DetectionEngine)
# ---------------------------------------------------------------------------
FEATURE_COLUMNS = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "SYN Flag Count",
    "ACK Flag Count",
    "FIN Flag Count",
    "Packet Length Mean",
    "Packet Length Std",
    "Idle Mean",
    "Active Mean",
]
TARGET_COLUMN = "Label"


def load_and_clean(path: Path) -> pd.DataFrame:
    """
    Load the dataset CSV and perform basic data cleaning.

    Args:
        path: Path to the raw CSV file.

    Returns:
        Cleaned :class:`pandas.DataFrame` with no NaNs or ±Inf values.
    """
    logger.info("Loading dataset from %s…", path)
    df = pd.read_csv(path)
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.dropna(inplace=True)
    df[TARGET_COLUMN] = df[TARGET_COLUMN].str.strip()
    logger.info("Dataset loaded: %d samples, %d features", len(df), len(df.columns))
    return df


def build_models(has_xgboost: bool = False) -> dict:
    """
    Construct the model dictionary to train.

    Args:
        has_xgboost: Whether XGBoost is available.

    Returns:
        Dict mapping model name → instantiated estimator.
    """
    models: dict = {
        "RandomForest": RandomForestClassifier(
            n_estimators=200, random_state=42, n_jobs=-1
        ),
        "NeuralNetwork": MLPClassifier(
            hidden_layer_sizes=(128, 64, 32),
            activation="relu",
            solver="adam",
            max_iter=300,
            random_state=42,
            early_stopping=True,
            validation_fraction=0.1,
        ),
    }
    if has_xgboost:
        models["XGBoost"] = XGBClassifier(
            n_estimators=200,
            max_depth=8,
            learning_rate=0.1,
            random_state=42,
            n_jobs=-1,
            use_label_encoder=False,
            eval_metric="mlogloss",
        )
    return models


def train_and_evaluate(
    name: str,
    model,
    X_train: pd.DataFrame,
    X_test: pd.DataFrame,
    y_train: pd.Series,
    y_test: pd.Series,
    y_train_enc,
    y_test_enc,
    le: LabelEncoder,
) -> dict:
    """
    Train *model* and return evaluation metrics.

    Args:
        name:        Model label used in logging and file naming.
        model:       Scikit-learn compatible estimator.
        X_train/test: Feature matrices.
        y_train/test: String label series.
        y_train/test_enc: Integer-encoded labels for XGBoost / MLPClassifier.
        le:          :class:`~sklearn.preprocessing.LabelEncoder` for inverse transform.

    Returns:
        Dict with keys ``Model``, ``Accuracy``, ``Precision``, ``Recall``, ``F1``.
    """
    logger.info("%s Training %s…", "=" * 20, name)

    if name in ("XGBoost", "NeuralNetwork"):
        model.fit(X_train, y_train_enc)
        preds = le.inverse_transform(model.predict(X_test))
    else:
        model.fit(X_train, y_train)
        preds = model.predict(X_test)

    acc  = accuracy_score(y_test, preds)
    prec = precision_score(y_test, preds, average="weighted", zero_division=0)
    rec  = recall_score(y_test,  preds, average="weighted", zero_division=0)
    f1   = f1_score(y_test,     preds, average="weighted", zero_division=0)

    logger.info(
        "%s → Acc: %.4f  Prec: %.4f  Rec: %.4f  F1: %.4f",
        name, acc, prec, rec, f1,
    )
    logger.info("Classification report:\n%s", classification_report(y_test, preds, zero_division=0))
    return {"Model": name, "Accuracy": acc, "Precision": prec, "Recall": rec, "F1 Score": f1}


if __name__ == "__main__":
    # ── 1. Load data ────────────────────────────────────────────────────
    df = load_and_clean(DATA_PATH)

    missing = [c for c in FEATURE_COLUMNS if c not in df.columns]
    if missing:
        raise ValueError(f"Missing columns in dataset: {missing}")

    X = df[FEATURE_COLUMNS]
    y = df[TARGET_COLUMN]

    logger.info("Label distribution:")
    for label, count in y.value_counts().items():
        logger.info("  %-30s %d", label, count)

    # ── 2. Split ────────────────────────────────────────────────────────
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # ── 3. Scale ────────────────────────────────────────────────────────
    logger.info("Fitting StandardScaler…")
    scaler = StandardScaler()
    X_train_s = pd.DataFrame(scaler.fit_transform(X_train), columns=FEATURE_COLUMNS, index=X_train.index)
    X_test_s  = pd.DataFrame(scaler.transform(X_test),      columns=FEATURE_COLUMNS, index=X_test.index)
    scaler_out = MODELS_DIR / "scaler.pkl"
    dump(scaler, scaler_out)
    logger.info("Scaler saved → %s", scaler_out)

    # ── 4. Encode labels ────────────────────────────────────────────────
    le = LabelEncoder()
    y_train_enc = le.fit_transform(y_train)
    y_test_enc  = le.transform(y_test)

    # ── 5. Train models ─────────────────────────────────────────────────
    models  = build_models(has_xgboost=HAS_XGBOOST)
    results = []

    _filename_map = {
        "RandomForest":  "rf_nids_model.pkl",
        "XGBoost":       "xgb_nids_model.pkl",
        "NeuralNetwork": "nn_nids_model.pkl",
    }

    for model_name, model in models.items():
        result = train_and_evaluate(
            model_name, model,
            X_train_s, X_test_s,
            y_train,   y_test,
            y_train_enc, y_test_enc, le,
        )
        results.append(result)

        out = MODELS_DIR / _filename_map[model_name]
        dump(model, out)
        logger.info("Model saved → %s", out)

    # ── 6. Summary ──────────────────────────────────────────────────────
    logger.info("=" * 60)
    logger.info("MODEL COMPARISON SUMMARY")
    logger.info("%-20s %-10s %-10s %-10s %-10s", "Model", "Accuracy", "Precision", "Recall", "F1")
    logger.info("-" * 60)
    for r in results:
        logger.info("%-20s %-10.4f %-10.4f %-10.4f %-10.4f",
                    r["Model"], r["Accuracy"], r["Precision"], r["Recall"], r["F1 Score"])

    # ── 7. RandomForest feature importance ──────────────────────────────
    rf = models["RandomForest"]
    logger.info("\nRandomForest feature importances:")
    for feat, imp in sorted(zip(FEATURE_COLUMNS, rf.feature_importances_),
                            key=lambda x: x[1], reverse=True):
        logger.info("  %-35s %.4f", feat, imp)

    logger.info("Training complete — all models and scaler saved to %s", MODELS_DIR)
