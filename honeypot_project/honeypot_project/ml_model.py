import pandas as pd
from sklearn.ensemble import IsolationForest
import joblib
import os
from utils import get_logger

logger = get_logger(__name__)

class AnomalyDetector:
    def __init__(self, model_path, contamination=0.05):
        self.model_path = model_path
        self.contamination = contamination
        self.model = IsolationForest(contamination=self.contamination, random_state=42)
        self.features = ['login_attempts', 'commands_run', 'duration', 'unique_users', 'unique_passwords']

    def train(self, df):
        if df is None or df.empty:
            logger.error("No data available to train the anomaly model.")
            return

        # We will train on the features
        X = df[self.features].fillna(0)
        self.model.fit(X)
        self.save_model()
        logger.info("Anomaly detection model trained and saved.")

    def predict(self, df):
        if df is None or df.empty:
            return pd.Series(dtype=int)

        self.load_model()
        X = df[self.features].fillna(0)
        # Predict returns 1 for inliers, -1 for outliers
        predictions = self.model.predict(X)
        df['anomaly'] = predictions
        
        anomalies = df[df['anomaly'] == -1]
        logger.info(f"Detected {len(anomalies)} anomalous sessions.")
        return anomalies

    def save_model(self):
        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        joblib.dump(self.model, self.model_path)

    def load_model(self):
        if os.path.exists(self.model_path):
            self.model = joblib.load(self.model_path)
        else:
            logger.warning("Model file not found. Please train first.")
