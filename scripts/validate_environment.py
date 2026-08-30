"""
Validates that the runtime environment has everything AI-Hybrid-IDPS needs.

Usage:
    python scripts/validate_environment.py
"""
from __future__ import annotations

import importlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

REQUIRED_PACKAGES = [
    ("fastapi", "FastAPI"),
    ("scapy", "Scapy"),
    ("pandas", "pandas"),
    ("numpy", "numpy"),
    ("sklearn", "scikit-learn"),
    ("joblib", "joblib"),
    ("yaml", "PyYAML"),
    ("sqlalchemy", "SQLAlchemy"),
]

CHECKS_PASSED = 0
CHECKS_FAILED = 0


def check(label: str, ok: bool, detail: str = ""):
    global CHECKS_PASSED, CHECKS_FAILED
    status = "OK" if ok else "FAIL"
    print(f"  [{status}] {label}" + (f" - {detail}" if detail else ""))
    if ok:
        CHECKS_PASSED += 1
    else:
        CHECKS_FAILED += 1


def main():
    print("=" * 70)
    print("AI-Hybrid-IDPS — Environment Validation")
    print("=" * 70)

    print(f"\nPython version: {sys.version}")
    check("Python >= 3.10", sys.version_info >= (3, 10))

    print("\nRequired packages:")
    for module_name, display_name in REQUIRED_PACKAGES:
        try:
            mod = importlib.import_module(module_name)
            version = getattr(mod, "__version__", "unknown")
            check(f"{display_name}", True, f"version {version}")
        except ImportError as e:
            check(f"{display_name}", False, str(e))

    print("\nConfiguration:")
    try:
        from config.settings import get_config
        config = get_config()
        check("config/config.yaml loads", True)
    except Exception as e:
        check("config/config.yaml loads", False, str(e))
        config = None

    print("\nDatabase:")
    if config:
        try:
            from database.db import init_db
            engine = init_db()
            check("SQLite database initializes", True, str(engine.url))
        except Exception as e:
            check("SQLite database initializes", False, str(e))

    print("\nFeature schema:")
    try:
        from feature_engineering.feature_extractor import get_feature_order
        features = get_feature_order()
        check("feature_schema.json loads", True, f"{len(features)} features")
    except Exception as e:
        check("feature_schema.json loads", False, str(e))

    print("\nNetwork interfaces (for live packet capture):")
    try:
        from capture.packet_capture import list_interfaces
        interfaces = list_interfaces()
        check("Network interfaces detected", len(interfaces) > 0, f"{len(interfaces)} found: {interfaces}")
    except Exception as e:
        check("Network interfaces detected", False, f"{e} (expected in sandboxed/CI environments; required on the machine actually running live capture)")

    print("\n" + "=" * 70)
    print(f"RESULT: {CHECKS_PASSED} passed, {CHECKS_FAILED} failed")
    print("=" * 70)

    sys.exit(1 if CHECKS_FAILED > 0 else 0)


if __name__ == "__main__":
    main()
