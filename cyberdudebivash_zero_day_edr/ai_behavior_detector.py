# cyberdudebivash_zero_day_edr/ai_behavior_detector.py
# Part of CYBERDUDEBIVASH® Zero-Day EDR & Patch Checker - Premium Edition v1.0.0
# Copyright © 2026 Bivash Kumar (CyberDudeBivash) - All Rights Reserved

import torch
import torch.nn as nn
import numpy as np
import logging
from typing import List, Dict, Any
from datetime import datetime
import os

logger = logging.getLogger(__name__)

class ZeroDayBehaviorAutoencoder(nn.Module):
    def __init__(self, input_dim: int = 10, hidden_dim: int = 16):
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, hidden_dim),
            nn.ReLU(),
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.ReLU(),
            nn.Linear(hidden_dim // 2, hidden_dim // 4)
        )
        self.decoder = nn.Sequential(
            nn.Linear(hidden_dim // 4, hidden_dim // 2),
            nn.ReLU(),
            nn.Linear(hidden_dim // 2, hidden_dim),
            nn.ReLU(),
            nn.Linear(hidden_dim, input_dim),
            nn.Sigmoid()
        )

    def forward(self, x):
        encoded = self.encoder(x)
        decoded = self.decoder(encoded)
        return decoded


class AIBbehaviorDetector:
    def __init__(self, model_path: str = None, device: str = None):
        self.device = device or ('cuda' if torch.cuda.is_available() else 'cpu')
        self.model = ZeroDayBehaviorAutoencoder(input_dim=10).to(self.device)
        self.threshold = 0.45

        if model_path and os.path.exists(model_path):
            try:
                state_dict = torch.load(model_path, map_location=self.device)
                self.model.load_state_dict(state_dict)
                logger.info(f"Loaded pre-trained behavior model from {model_path}")
            except Exception as e:
                logger.warning(f"Failed to load model {model_path}: {e}. Using untrained model.")
        else:
            logger.info("Initializing new (untrained) behavior autoencoder.")

        self.model.eval()

    def prepare_features(self, vulnerabilities: List[Dict[str, Any]]) -> torch.Tensor:
        features = []
        now = datetime.now()

        for vuln in vulnerabilities:
            try:
                version_str = str(vuln.get('version', '0.0'))
                major = float(version_str.split('.')[0]) if '.' in version_str else 0.0
                cvss = float(vuln.get('cvss', 0.0))
                pub_date_str = vuln.get('published', '2020-01-01T00:00:00')
                try:
                    pub_date = datetime.fromisoformat(pub_date_str.replace('Z', '+00:00'))
                    days_old = (now - pub_date).days / 365.25
                except:
                    days_old = 0.0

                vector = [major, cvss, days_old, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
                features.append(vector)
            except Exception as e:
                logger.debug(f"Feature extraction failed for {vuln.get('cve')}: {e}")
                continue

        if not features:
            return torch.zeros((1, 10), dtype=torch.float32, device=self.device)

        return torch.tensor(features, dtype=torch.float32, device=self.device)

    @torch.no_grad()
    def detect_anomalies(self, vulnerabilities: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not vulnerabilities:
            return []

        features = self.prepare_features(vulnerabilities)
        reconstructed = self.model(features)
        mse = torch.mean((features - reconstructed) ** 2, dim=1)

        anomalies = []
        for idx, score in enumerate(mse):
            if score.item() > self.threshold:
                vuln = vulnerabilities[idx].copy()
                vuln['anomaly_score'] = round(float(score.item()), 4)
                vuln['anomaly_reason'] = "Unusual vulnerability pattern detected by AI autoencoder"
                anomalies.append(vuln)
                logger.warning(f"AI Anomaly: {vuln.get('cve')} - score: {score.item():.4f}")

        return anomalies

    def save_model(self, path: str):
        try:
            torch.save(self.model.state_dict(), path)
            logger.info(f"Model saved to {path}")
        except Exception as e:
            logger.error(f"Failed to save model: {e}")