"""
Prevention layer.

Modes (config.yaml -> prevention.mode):
  dry_run     - decisions are computed and logged, NO system commands executed (default, safe)
  alert_only  - same as dry_run but framed as a deliberate "never block" policy
  block       - actually attempts to block, ONLY if prevention.dry_run is also explicitly False

`dry_run: true` is a master safety switch independent of `mode` - both must
agree to allow real blocking. This double-gate is intentional: changing one
YAML key should not be enough to start executing firewall commands.

Already-blocked sources: a source IP that is currently within its block
window (whether that block was a real firewall rule or a dry-run "would
block") is tracked with an expiry timestamp. A subsequent BLOCK decision for
the same source IP while still within that window does NOT re-execute a
firewall command or spam a duplicate dry-run log line - it reports
`ALREADY_BLOCKED` instead. This is checked and enforced the same way in both
dry-run and real modes, so the "already blocked" behavior is fully testable
without needing real blocking enabled.
"""
from __future__ import annotations

import logging
import platform
import subprocess
import time
from dataclasses import dataclass
from typing import Dict, Optional

logger = logging.getLogger("idps.prevention")


@dataclass
class PreventionResult:
    decision: str                  # ALLOW / ALERT / BLOCK (as received from risk engine)
    prevention_status: str         # DRY_RUN / APPLIED / SKIPPED / ALREADY_BLOCKED / ALERT_ONLY / FAILED
    action_taken: Optional[str] = None
    reason: str = ""


class PreventionEngine:
    def __init__(self, config: dict):
        pc = config["prevention"]
        self.mode = pc.get("mode", "dry_run")
        self.dry_run = bool(pc.get("dry_run", True))
        self.block_backend = pc.get("block_backend", "windows_firewall")
        self.block_duration = pc.get("block_duration_seconds", 300)
        # source_ip -> unix timestamp when the block expires
        self._blocked_until: Dict[str, float] = {}

    def _prune_expired(self, now: float):
        expired = [ip for ip, until in self._blocked_until.items() if until <= now]
        for ip in expired:
            del self._blocked_until[ip]

    def is_blocked(self, source_ip: Optional[str], now: Optional[float] = None) -> bool:
        if not source_ip:
            return False
        now = now if now is not None else time.time()
        self._prune_expired(now)
        return source_ip in self._blocked_until

    def apply(self, decision: str, source_ip: Optional[str], reason: str) -> PreventionResult:
        if decision != "BLOCK":
            return PreventionResult(
                decision=decision,
                prevention_status="SKIPPED",
                reason="No prevention action required for this decision.",
            )

        now = time.time()

        if self.mode == "alert_only":
            logger.info(f"[ALERT_ONLY] Would alert on {source_ip}: {reason}")
            return PreventionResult(
                decision=decision,
                prevention_status="ALERT_ONLY",
                reason="Prevention mode is alert_only; no blocking action is ever taken.",
            )

        # Already-blocked check applies uniformly in dry-run and real block mode.
        if self.is_blocked(source_ip, now):
            remaining = int(self._blocked_until[source_ip] - now)
            logger.info(f"[ALREADY_BLOCKED] {source_ip} still blocked for {remaining}s")
            return PreventionResult(
                decision=decision,
                prevention_status="ALREADY_BLOCKED",
                action_taken=f"source_ip={source_ip} already blocked, {remaining}s remaining",
                reason=reason,
            )

        if self.mode != "block" or self.dry_run:
            logger.info(f"[DRY_RUN] Would block {source_ip}: {reason}")
            if source_ip:
                self._blocked_until[source_ip] = now + self.block_duration
            return PreventionResult(
                decision=decision,
                prevention_status="DRY_RUN",
                action_taken=f"(dry-run) would block source_ip={source_ip} for {self.block_duration}s",
                reason=reason,
            )

        # Real blocking path - only reachable if mode == "block" AND dry_run == False
        if not source_ip:
            return PreventionResult(
                decision=decision,
                prevention_status="FAILED",
                reason="Cannot block: no source_ip provided.",
            )

        try:
            action = self._execute_block(source_ip)
            self._blocked_until[source_ip] = now + self.block_duration
            return PreventionResult(
                decision=decision,
                prevention_status="APPLIED",
                action_taken=action,
                reason=reason,
            )
        except Exception as e:
            logger.error(f"Failed to block {source_ip}: {e}")
            return PreventionResult(
                decision=decision,
                prevention_status="FAILED",
                reason=f"Block attempt failed: {e}",
            )

    def _execute_block(self, source_ip: str) -> str:
        """
        Executes a platform-appropriate block. Only called when dry_run is
        explicitly disabled. On Windows, uses netsh advfirewall (requires admin).
        This method deliberately does NOT run in this sandboxed Linux container;
        it is exercised via unit tests with subprocess mocked.
        """
        system = platform.system()
        if system == "Windows" and self.block_backend == "windows_firewall":
            rule_name = f"IDPS_BLOCK_{source_ip}"
            cmd = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}", "dir=in", "action=block",
                f"remoteip={source_ip}",
            ]
            subprocess.run(cmd, check=True, capture_output=True, timeout=10)
            return f"windows_firewall rule '{rule_name}' created for {source_ip}"

        raise RuntimeError(
            f"No block backend implemented for platform={system}, backend={self.block_backend}"
        )

    def status(self) -> dict:
        now = time.time()
        self._prune_expired(now)
        return {
            "mode": self.mode,
            "dry_run": self.dry_run,
            "block_backend": self.block_backend,
            "currently_blocked_count": len(self._blocked_until),
            "currently_blocked_ips": list(self._blocked_until.keys()),
        }
