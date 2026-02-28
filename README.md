# CYBERDUDEBIVASH® Zero-Day EDR & Patch Checker - Premium Edition v1.0.0

Thank you for purchasing! This enterprise tool detects zero-days across multiple feeds, checks your system versions, and uses PyTorch AI to flag anomalous patterns. Integrates with QRadar for offense creation and OpenCTI for enrichment.

## Quick Start (5 minutes)
1. Unzip the folder
2. Open Command Prompt here
3. Install dependencies: `pip install -r requirements.txt`
4. Install editable: `pip install -e .`
5. Verify: `pytest -v` (should pass 100%)
6. Run: `python -m cyberdudebivash_zero_day_edr.zero_day_checker --config config.yaml`

## Features
• Multi-feed zero-day scanning (NIST NVD, cvefeed.io, custom)
• Version comparison for your systems (configurable in config.yaml)
• PyTorch AI autoencoder for behavior anomaly detection
• QRadar offense push (via REST API)
• Async, secure, logged, Docker-ready
• Full pytest coverage

## Configuration (config.yaml)
Edit feeds, system_versions, QRadar URL, etc.

## Support
Issues or customizations? Reply via Gumroad or cyberdudebivash.com.

Lifetime access + updates included.

Stay ahead of zero-days.
Bivash Kumar (CyberDudeBivash)