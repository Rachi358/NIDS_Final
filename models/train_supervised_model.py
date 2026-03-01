# models/train_supervised_model.py

import os
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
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

# -------------------------------
# 1️ Load Dataset


DATA_PATH = os.path.join("dataset", "Week_filtered.csv")

print(" Loading dataset...")
df = pd.read_csv(DATA_PATH)

# -------------------------------
# 2️ Clean Dataset


print(" Cleaning dataset...")
df = df.replace([np.inf, -np.inf], np.nan)
df = df.dropna()

# -------------------------------
# 3️ Feature Selection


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
    raise ValueError(f"❌ Missing columns in dataset: {missing_cols}")

print(" All required features found.")

# -------------------------------
# 4️ Prepare Data


X = df[FEATURE_COLUMNS]
y = df[TARGET_COLUMN]

print("\n Label Distribution:")
print(y.value_counts())

# -------------------------------
# 5️ Train-Test Split


X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

# -------------------------------
# 6️ Train Model


print("\n Training RandomForest model...")

model = RandomForestClassifier(
    n_estimators=200,
    random_state=42,
    n_jobs=-1
)

model.fit(X_train, y_train)

# -------------------------------
# 7️ Performance on Test Data


print("\n Performance on Test Data")

preds = model.predict(X_test)

accuracy = accuracy_score(y_test, preds)
precision = precision_score(y_test, preds, average="weighted")
recall = recall_score(y_test, preds, average="weighted")
f1 = f1_score(y_test, preds, average="weighted")

print(f"\nAccuracy  : {accuracy:.4f}")
print(f"Precision : {precision:.4f}")
print(f"Recall    : {recall:.4f}")
print(f"F1 Score  : {f1:.4f}")

print("\n Classification Report:")
print(classification_report(y_test, preds))

print("\n Confusion Matrix:")
print(confusion_matrix(y_test, preds))

# -------------------------------
# 8️ Feature Importance


print("\n Feature Importance:")
importances = model.feature_importances_

for feature, importance in sorted(
    zip(FEATURE_COLUMNS, importances),
    key=lambda x: x[1],
    reverse=True
):
    print(f"{feature:<35} {importance:.4f}")

# -------------------------------
# 9️ Save Model


MODEL_PATH = os.path.join("models", "rf_nids_model.pkl")
dump(model, MODEL_PATH)

print(f"\nModel saved successfully at: {MODEL_PATH}")