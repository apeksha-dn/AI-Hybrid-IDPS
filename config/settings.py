"""
Central configuration loader.

Every module imports `get_config()` from here instead of reading
config.yaml directly or hardcoding values.
"""
from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Any, Dict

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = PROJECT_ROOT / "config" / "config.yaml"

_lock = threading.Lock()
_config_cache: Dict[str, Any] | None = None


def _resolve_paths(config: Dict[str, Any]) -> Dict[str, Any]:
    """Convert relative paths in config to absolute paths rooted at PROJECT_ROOT."""
    config["database"]["path"] = str(PROJECT_ROOT / config["database"]["path"])
    config["models"]["base_dir"] = str(PROJECT_ROOT / config["models"]["base_dir"])
    for name, spec in config["models"]["detectors"].items():
        spec["dir"] = str(PROJECT_ROOT / spec["dir"])
    config["features"]["schema_file"] = str(PROJECT_ROOT / config["features"]["schema_file"])
    config["logging"]["log_dir"] = str(PROJECT_ROOT / config["logging"]["log_dir"])
    config["capture"]["pcap_dir"] = str(PROJECT_ROOT / config["capture"]["pcap_dir"])
    return config


def load_config(force_reload: bool = False) -> Dict[str, Any]:
    """Load config.yaml once and cache it (thread-safe)."""
    global _config_cache
    with _lock:
        if _config_cache is not None and not force_reload:
            return _config_cache

        if not CONFIG_PATH.exists():
            raise FileNotFoundError(f"Config file not found at {CONFIG_PATH}")

        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            config = yaml.safe_load(f)

        # Allow environment variable overrides for a few sensitive/deployment values
        env_overrides = {
            ("api", "port"): ("IDPS_API_PORT", int),
            ("prevention", "dry_run"): ("IDPS_DRY_RUN", lambda v: v.lower() == "true"),
            ("database", "path"): ("IDPS_DB_PATH", str),
        }
        for (section, key), (env_var, caster) in env_overrides.items():
            if env_var in os.environ:
                config[section][key] = caster(os.environ[env_var])

        config = _resolve_paths(config)
        _config_cache = config
        return _config_cache


def get_config() -> Dict[str, Any]:
    return load_config()


if __name__ == "__main__":
    import json
    print(json.dumps(get_config(), indent=2, default=str))
