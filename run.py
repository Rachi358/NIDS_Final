from app.ids import IntrusionDetectionSystem
from joblib import load

if __name__ == "__main__":

    # Initialize IDS
    ids = IntrusionDetectionSystem(
        interface="MediaTek Wi-Fi 6 MT7921 Wireless LAN Card"
    )

    print("Loading trained model...")

    # Load trained supervised model
    ids.detection_engine.model = load("models/rf_nids_model.pkl")

    print("Model loaded successfully.")
    print("Starting IDS...\n")

    # Start real-time monitoring
    ids.start()
