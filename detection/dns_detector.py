"""
Stateful DNS spoofing detection - works with zero ML dependency.

Tracks outstanding DNS requests by transaction ID and validates responses:
 - response with no matching outstanding request (unsolicited)
 - transaction ID / query name mismatch between request and response
 - multiple differing responses arriving for the same transaction ID
   (classic race-condition DNS spoofing / cache-poisoning pattern)
 - response arriving from a server not in the trusted allowlist (if configured)
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from feature_engineering.packet_normalizer import NormalizedPacket


@dataclass
class DnsAlert:
    attack_type: str = "DNS_SPOOFING"
    dns_query: Optional[str] = None
    dns_expected: Optional[str] = None
    dns_observed: Optional[str] = None
    source_ip: Optional[str] = None
    timestamp: float = field(default_factory=time.time)
    severity: str = "HIGH"
    reason: str = ""


@dataclass
class _PendingQuery:
    query_name: str
    query_type: str
    client_ip: str
    server_ip: str
    sent_at: float
    first_answer: Optional[List[str]] = None
    response_count: int = 0


class DnsSpoofDetector:
    def __init__(self, pending_ttl: float = 10.0, trusted_servers: Optional[List[str]] = None):
        self.pending_ttl = pending_ttl
        self.trusted_servers = set(trusted_servers or [])
        # keyed by (transaction_id, client_ip)
        self._pending: Dict[tuple, _PendingQuery] = {}

    def process(self, np: NormalizedPacket) -> List[DnsAlert]:
        if np.protocol != "DNS" or np.dns_transaction_id is None:
            return []

        alerts: List[DnsAlert] = []
        self._expire_stale(np.timestamp)

        if not np.dns_is_response:
            # This is a query. src_ip = client, dst_ip = server
            key = (np.dns_transaction_id, np.src_ip)
            self._pending[key] = _PendingQuery(
                query_name=np.dns_query_name or "",
                query_type=np.dns_query_type or "",
                client_ip=np.src_ip,
                server_ip=np.dst_ip,
                sent_at=np.timestamp,
            )
            return alerts

        # This is a response. dst_ip = client, src_ip = responding server
        key = (np.dns_transaction_id, np.dst_ip)
        pending = self._pending.get(key)

        if pending is None:
            alerts.append(DnsAlert(
                dns_query=np.dns_query_name,
                dns_observed=", ".join(np.dns_answers) if np.dns_answers else None,
                source_ip=np.src_ip,
                timestamp=np.timestamp,
                severity="HIGH",
                reason=(
                    f"DNS response for transaction ID {np.dns_transaction_id} received with no "
                    f"matching outstanding request (possible spoofed/injected response)"
                ),
            ))
            return alerts

        if self.trusted_servers and np.src_ip not in self.trusted_servers:
            alerts.append(DnsAlert(
                dns_query=pending.query_name,
                dns_observed=", ".join(np.dns_answers) if np.dns_answers else None,
                source_ip=np.src_ip,
                timestamp=np.timestamp,
                severity="MEDIUM",
                reason=f"DNS response for '{pending.query_name}' came from untrusted server {np.src_ip}",
            ))

        if np.dns_query_name and pending.query_name and np.dns_query_name != pending.query_name:
            alerts.append(DnsAlert(
                dns_query=pending.query_name,
                dns_expected=pending.query_name,
                dns_observed=np.dns_query_name,
                source_ip=np.src_ip,
                timestamp=np.timestamp,
                severity="HIGH",
                reason="DNS response query name does not match the original request (transaction mismatch)",
            ))

        pending.response_count += 1
        if pending.first_answer is None:
            pending.first_answer = list(np.dns_answers)
        else:
            if set(pending.first_answer) != set(np.dns_answers) and np.dns_answers:
                alerts.append(DnsAlert(
                    dns_query=pending.query_name,
                    dns_expected=", ".join(pending.first_answer),
                    dns_observed=", ".join(np.dns_answers),
                    source_ip=np.src_ip,
                    timestamp=np.timestamp,
                    severity="CRITICAL",
                    reason=(
                        f"Multiple differing DNS responses received for the same transaction ID "
                        f"({pending.response_count + 1} responses) — classic DNS race/spoofing pattern"
                    ),
                ))

        return alerts

    def _expire_stale(self, now: float):
        stale = [k for k, v in self._pending.items() if now - v.sent_at > self.pending_ttl]
        for k in stale:
            del self._pending[k]

    def reset(self):
        self._pending.clear()
