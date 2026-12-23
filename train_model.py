
import os
import joblib
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder
from sklearn.pipeline import Pipeline
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    classification_report,
    confusion_matrix
)


# ==========================================
# 1. PROJECT PATHS
# ==========================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATASET_PATH = os.path.join(
    BASE_DIR,
    "dataset",
    "PS_20174392719_1491204439457_log.csv"
)

MODEL_DIR = os.path.join(BASE_DIR, "model")

MODEL_PATH = os.path.join(
    MODEL_DIR,
    "fraud_detection_model.pkl"
)

os.makedirs(MODEL_DIR, exist_ok=True)


# ==========================================
# 2. DATASET SETTINGS
# ==========================================

CHUNK_SIZE = 250000
LEGITIMATE_SAMPLES_PER_CHUNK = 20000
MAX_LEGITIMATE_SAMPLES = 400000

FEATURE_COLUMNS = [
    "step",
    "type",
    "amount",
    "oldbalanceOrg",
    "newbalanceOrig",
    "oldbalanceDest",
    "newbalanceDest"
]

TARGET_COLUMN = "isFraud"


# ==========================================
# 3. LOAD DATASET IN CHUNKS
# ==========================================

def load_dataset():

    print("\nLoading PaySim dataset...")

    if not os.path.exists(DATASET_PATH):
        raise FileNotFoundError(
            f"Dataset not found: {DATASET_PATH}"
        )

    fraud_chunks = []
    legitimate_chunks = []

    total_rows = 0

    reader = pd.read_csv(
        DATASET_PATH,
        usecols=FEATURE_COLUMNS + [TARGET_COLUMN],
        chunksize=CHUNK_SIZE
    )

    for chunk_number, chunk in enumerate(reader, start=1):

        total_rows += len(chunk)

        # Keep all fraud examples
        fraud_data = chunk[
            chunk[TARGET_COLUMN] == 1
        ]

        # Randomly sample legitimate examples
        legitimate_data = chunk[
            chunk[TARGET_COLUMN] == 0
        ]

        if not fraud_data.empty:
            fraud_chunks.append(fraud_data)

        if not legitimate_data.empty:

            sample_count = min(
                LEGITIMATE_SAMPLES_PER_CHUNK,
                len(legitimate_data)
            )

            legitimate_sample = legitimate_data.sample(
                n=sample_count,
                random_state=42
            )

            legitimate_chunks.append(legitimate_sample)

        print(
            f"Processed chunk {chunk_number} | "
            f"Rows scanned: {total_rows:,}"
        )

    if not fraud_chunks or not legitimate_chunks:
        raise ValueError(
            "Dataset must contain both fraud and legitimate transactions."
        )

    fraud_df = pd.concat(
        fraud_chunks,
        ignore_index=True
    )

    legitimate_df = pd.concat(
        legitimate_chunks,
        ignore_index=True
    )

    # Limit the number of legitimate examples
    if len(legitimate_df) > MAX_LEGITIMATE_SAMPLES:

        legitimate_df = legitimate_df.sample(
            n=MAX_LEGITIMATE_SAMPLES,
            random_state=42
        )

    # Combine both classes
    dataset = pd.concat(
        [fraud_df, legitimate_df],
        ignore_index=True
    )

    # Shuffle the dataset
    dataset = dataset.sample(
        frac=1,
        random_state=42
    ).reset_index(drop=True)

    print("\nDataset loading completed!")

    print("Total rows scanned:", f"{total_rows:,}")
    print("Fraud samples:", f"{len(fraud_df):,}")
    print("Legitimate samples:", f"{len(legitimate_df):,}")
    print("Training dataset size:", f"{len(dataset):,}")

    return dataset


# ==========================================
# 4. PREPROCESS DATA
# ==========================================

def preprocess_data(dataset):

    print("\nPreparing features...")

    X = dataset[FEATURE_COLUMNS].copy()
    y = dataset[TARGET_COLUMN].astype(int)

    # Convert transaction type to string
    X["type"] = X["type"].astype(str)

    # Check missing values
    if X.isnull().any().any():
        raise ValueError(
            "Dataset contains missing feature values."
        )

    print("Feature preparation completed.")

    return X, y


# ==========================================
# 5. BUILD MACHINE LEARNING PIPELINE
# ==========================================

def build_model():

    categorical_features = ["type"]

    numerical_features = [
        "step",
        "amount",
        "oldbalanceOrg",
        "newbalanceOrig",
        "oldbalanceDest",
        "newbalanceDest"
    ]

    preprocessor = ColumnTransformer(
        transformers=[
            (
                "category",
                OneHotEncoder(handle_unknown="ignore"),
                categorical_features
            ),
            (
                "numbers",
                "passthrough",
                numerical_features
            )
        ]
    )

    classifier = RandomForestClassifier(
        n_estimators=100,
        max_depth=15,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=-1
    )

    pipeline = Pipeline(
        steps=[
            ("preprocessor", preprocessor),
            ("classifier", classifier)
        ]
    )

    return pipeline


# ==========================================
# 6. TRAIN MODEL
# ==========================================

def train_model():

    dataset = load_dataset()

    X, y = preprocess_data(dataset)

    print("\nSplitting training and testing data...")

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    print("Training samples:", f"{len(X_train):,}")
    print("Testing samples:", f"{len(X_test):,}")

    print("\nBuilding Random Forest model...")

    model = build_model()

    print("\nTraining started. Please wait...")

    model.fit(X_train, y_train)

    print("\nModel training completed!")

    # ======================================
    # 7. MODEL PREDICTIONS
    # ======================================

    print("\nEvaluating model...")

    predictions = model.predict(X_test)

    probabilities = model.predict_proba(X_test)[:, 1]

    # ======================================
    # 8. MODEL EVALUATION
    # ======================================

    accuracy = accuracy_score(
        y_test,
        predictions
    )

    precision = precision_score(
        y_test,
        predictions,
        zero_division=0
    )

    recall = recall_score(
        y_test,
        predictions,
        zero_division=0
    )

    f1 = f1_score(
        y_test,
        predictions,
        zero_division=0
    )

    roc_auc = roc_auc_score(
        y_test,
        probabilities
    )

    print("\n===================================")
    print("       FRAUDSHIELD AI RESULTS")
    print("===================================")

    print(f"Accuracy  : {accuracy * 100:.2f}%")
    print(f"Precision : {precision * 100:.2f}%")
    print(f"Recall    : {recall * 100:.2f}%")
    print(f"F1 Score  : {f1 * 100:.2f}%")
    print(f"ROC-AUC   : {roc_auc:.4f}")

    print("\nClassification Report:")

    print(
        classification_report(
            y_test,
            predictions,
            target_names=[
                "Legitimate",
                "Fraud"
            ],
            zero_division=0
        )
    )

    print("\nConfusion Matrix:")

    print(
        confusion_matrix(
            y_test,
            predictions
        )
    )

    # ======================================
    # 9. SAVE TRAINED MODEL
    # ======================================

    print("\nSaving trained model...")

    joblib.dump(
        model,
        MODEL_PATH,
        compress=3
    )

    print("\n===================================")
    print("MODEL SAVED SUCCESSFULLY!")
    print("===================================")

    print("Saved location:")
    print(MODEL_PATH)


# ==========================================
# 10. MAIN PROGRAM
# ==========================================

if __name__ == "__main__":

    try:
        train_model()

    except FileNotFoundError as error:
        print("\nDATASET ERROR:")
        print(error)

    except Exception as error:
        print("\nTRAINING ERROR:")
        print(error)
        raise
