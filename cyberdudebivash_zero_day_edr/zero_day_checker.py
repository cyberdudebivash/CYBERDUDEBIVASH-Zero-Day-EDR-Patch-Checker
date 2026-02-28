# cyberdudebivash_zero_day_edr/zero_day_checker.py
# Part of CYBERDUDEBIVASH® Zero-Day EDR & Patch Checker - Premium Edition v1.0.0
# Copyright © 2026 Bivash Kumar (CyberDudeBivash) - All Rights Reserved

import requests
import logging
import asyncio
import yaml
import os
from typing import Dict, List, Any
from datetime import datetime
import pandas as pd
from .ai_behavior_detector import AIBbehaviorDetector  # relative import from package

logger = logging.getLogger(__name__)

class CyberDudeBivashZeroDayEDR:
    def __init__(self, config: Dict[str, Any]):
        self.feeds = config.get('feeds', [])
        self.system_versions = config.get('system_versions', {})
        self.qradar_url = config.get('qradar_url')
        self.qradar_token = os.getenv('QRADAR_TOKEN')
        self.ai_enabled = config.get('ai_enabled', False)
        self.output_format = config.get('output_format', 'json')

        # Initialize empty DataFrame for IOCs/vulns
        self.iocs = pd.DataFrame(columns=['cve', 'product', 'version', 'cvss', 'published', 'source'])

        self.ai_detector = AIBbehaviorDetector() if self.ai_enabled else None

    async def check_patches(self) -> List[Dict]:
        vulnerabilities = []
        for feed in self.feeds:
            try:
                response = requests.get(feed, timeout=15)
                response.raise_for_status()
                data = response.json()
                for vuln in data.get('vulnerabilities', []):
                    product = vuln.get('product')
                    if product in self.system_versions:
                        current = self.system_versions[product]
                        vuln_version = vuln.get('version', '0.0')
                        if self._version_less_than(vuln_version, current):
                            logger.warning(f"Zero-Day Detected: {vuln.get('cve')} on {product}")
                            vulnerabilities.append(vuln)
            except Exception as e:
                logger.error(f"Feed {feed} failed: {e}")
        if self.ai_enabled and vulnerabilities:
            anomalies = self.ai_detector.detect_anomalies(vulnerabilities)
            vulnerabilities.extend(anomalies)
        return vulnerabilities

    def _version_less_than(self, v1: str, v2: str) -> bool:
        """Compare version strings (simple major.minor comparison)."""
        try:
            v1_parts = [float(x) for x in v1.split('.')[:2]]
            v2_parts = [float(x) for x in v2.split('.')[:2]]
            return v1_parts < v2_parts
        except (ValueError, IndexError):
            return False  # invalid version treated as not vulnerable

    def _run_ai_behavior_check(self, vulns: List[Dict]):
        """Delegate to AI detector (called from check_patches)."""
        if self.ai_detector:
            self.ai_detector.detect_anomalies(vulns)