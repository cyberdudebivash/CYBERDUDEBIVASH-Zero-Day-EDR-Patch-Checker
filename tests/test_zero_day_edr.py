# tests/test_zero_day_edr.py
# Part of CYBERDUDEBIVASH® Zero-Day EDR & Patch Checker - Premium Edition v1.0.0
# Copyright © 2026 Bivash Kumar (CyberDudeBivash) - All Rights Reserved

import pytest
import pandas as pd
import torch
import numpy as np
from pathlib import Path
from datetime import datetime

# Required for async tests
pytest_plugins = ["pytest_asyncio"]

from cyberdudebivash_zero_day_edr.zero_day_checker import CyberDudeBivashZeroDayEDR
from cyberdudebivash_zero_day_edr.ai_behavior_detector import AIBbehaviorDetector


@pytest.fixture
def minimal_config():
    return {
        'feeds': [],
        'system_versions': {'SolarWinds': '15.5', 'OpenEMR': '7.0.2'},
        'qradar_url': 'https://example-qradar.com',
        'ai_enabled': False,
        'output_format': 'json'
    }


@pytest.fixture
def sample_vulnerabilities():
    return [
        {'cve': 'CVE-2026-9999', 'product': 'SolarWinds', 'version': '15.4', 'cvss': 9.8, 'published': '2026-02-01T00:00:00'},
        {'cve': 'CVE-2026-8888', 'product': 'OpenEMR', 'version': '7.0.1', 'cvss': 8.1, 'published': '2026-01-15T00:00:00'}
    ]


def test_init(minimal_config):
    checker = CyberDudeBivashZeroDayEDR(minimal_config)
    assert checker is not None
    assert checker.system_versions == minimal_config['system_versions']
    assert checker.ai_enabled is False
    assert checker.iocs.empty is True  # now initialized


def test_ai_detector_init():
    detector = AIBbehaviorDetector()
    assert detector.model is not None
    assert detector.threshold == 0.45
    assert detector.device in ['cpu', 'cuda']


def test_prepare_features_ai_detector(sample_vulnerabilities):
    detector = AIBbehaviorDetector()
    features = detector.prepare_features(sample_vulnerabilities)
    assert isinstance(features, torch.Tensor)
    assert features.shape == (len(sample_vulnerabilities), 10)
    assert features.dtype == torch.float32

    # Floating-point safe comparison
    assert np.isclose(features[0, 0].item(), 15.0, atol=0.01)
    assert np.isclose(features[0, 1].item(), 9.8, atol=0.01)


@pytest.mark.asyncio
async def test_check_patches_no_feeds(minimal_config):
    checker = CyberDudeBivashZeroDayEDR(minimal_config)
    results = await checker.check_patches()
    assert isinstance(results, list)
    assert len(results) == 0


@pytest.mark.asyncio
async def test_ai_anomaly_detection(minimal_config, sample_vulnerabilities, monkeypatch):
    checker = CyberDudeBivashZeroDayEDR(minimal_config)
    checker.ai_enabled = True
    checker.ai_detector = AIBbehaviorDetector()

    # Mock high error to force anomaly
    def mock_forward(x):
        return x * 0.1  # high MSE
    monkeypatch.setattr(checker.ai_detector.model, 'forward', mock_forward)

    anomalies = checker.ai_detector.detect_anomalies(sample_vulnerabilities)
    assert len(anomalies) > 0  # should flag anomalies with mocked model