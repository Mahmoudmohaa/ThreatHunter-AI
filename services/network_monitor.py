"""
Educational passive network observer using Scapy (defensive / lab use only).

Captures basic IPv4 metadata from the local machine's interfaces, applies simple
heuristics for suspicious *patterns* (volume, ICMP spikes, sensitive ports, many
distinct destination ports to one host), and optionally persists findings as
ThreatLog rows.

Safety:
- Does not send, modify, or inject packets.
- Default configuration only *retains* traffic involving loopback (127.0.0.0/8),
  suitable for local lab exercises without surveilling the LAN.
- Start/stop is explicit from the UI so raw capture does not run until the
  operator chooses (permissions, Npcap, etc.).
"""

from __future__ import annotations

import logging
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional, Tuple

try:
    from scapy.all import ICMP  # type: ignore
    from scapy.all import IP  # type: ignore
    from scapy.all import TCP  # type: ignore
    from scapy.all import UDP  # type: ignore
    from scapy.all import sniff  # type: ignore

    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

from flask import Flask

logger = logging.getLogger(__name__)

# Ports often abused or probed in classrooms / labs (informational heuristic only).
SENSITIVE_TCP_UDP_PORTS = frozenset(
    {
        21,
        22,
        23,
        25,
        135,
        139,
        445,
        1433,
        3306,
        3389,
        5432,
        5900,
        6379,
        8080,
        27017,
    }
)

# --- Tunable detection thresholds (educational defaults) ---
WINDOW_HIGH_VOLUME_SEC = 10.0
HIGH_VOLUME_PACKET_THRESHOLD = 80  # many packets from one src quickly

WINDOW_ICMP_SEC = 10.0
ICMP_BURST_THRESHOLD = 28

WINDOW_PORTSCAN_SEC = 18.0
PORTSCAN_UNIQUE_DPORTS = 14  # distinct destination ports to same dst host

DB_ALERT_COOLDOWN_SEC = 240.0  # per (rule, source_ip) to avoid SQLite spam


@dataclass
class PacketRecord:
    """Minimal metadata shown on the Live Monitor page."""

    timestamp_iso: str
    src_ip: str
    dst_ip: str
    protocol: str
    detail: str


@dataclass
class SuspiciousEventRecord:
    """In-memory alert before / alongside ThreatLog creation."""

    timestamp_iso: str
    rule: str
    severity: str
    src_ip: str
    summary: str


@dataclass
class NetworkMonitorService:
    """Thread-backed sniffer with ring buffers and simple analytics."""

    app: Flask
    _running: bool = field(default=False, repr=False)
    _thread: Optional[threading.Thread] = field(default=None, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _packets: Deque[PacketRecord] = field(default_factory=lambda: deque(maxlen=250))
    _events: Deque[SuspiciousEventRecord] = field(default_factory=lambda: deque(maxlen=120))
    _last_error: Optional[str] = field(default=None, repr=False)
    _started_at_iso: Optional[str] = field(default=None, repr=False)

    # Detection state (only touched under _lock)
    _src_times: Dict[str, Deque[float]] = field(default_factory=dict, repr=False)
    _icmp_times: Dict[str, Deque[float]] = field(default_factory=dict, repr=False)
    _scan_ports: Dict[Tuple[str, str], Deque[Tuple[float, int]]] = field(
        default_factory=dict, repr=False
    )
    _db_cooldown: Dict[Tuple[str, str], float] = field(default_factory=dict, repr=False)

    def status(self) -> Dict[str, Any]:
        """Snapshot for JSON API / templates."""
        with self._lock:
            return {
                "scapy_available": SCAPY_AVAILABLE,
                "running": self._running,
                "last_error": self._last_error,
                "started_at": self._started_at_iso,
                "packet_count_visible": len(self._packets),
                "event_count_visible": len(self._events),
            }

    def get_packets_snapshot(self, limit: int = 80) -> List[Dict[str, Any]]:
        with self._lock:
            rows = list(self._packets)[-limit:]
        return [
            {
                "timestamp": p.timestamp_iso,
                "src_ip": p.src_ip,
                "dst_ip": p.dst_ip,
                "protocol": p.protocol,
                "detail": p.detail,
            }
            for p in reversed(rows)
        ]

    def get_events_snapshot(self, limit: int = 40) -> List[Dict[str, Any]]:
        with self._lock:
            rows = list(self._events)[-limit:]
        return [
            {
                "timestamp": e.timestamp_iso,
                "rule": e.rule,
                "severity": e.severity,
                "src_ip": e.src_ip,
                "summary": e.summary,
            }
            for e in reversed(rows)
        ]

    def start(self) -> Tuple[bool, str]:
        """Begin background sniffing (no-op if already running)."""
        if not SCAPY_AVAILABLE:
            return False, "Scapy is not installed. Run: pip install scapy"
        with self._lock:
            if self._running:
                return True, "Monitor already running."
            self._running = True
            self._last_error = None
            self._started_at_iso = datetime.now(timezone.utc).isoformat()
        self._thread = threading.Thread(target=self._sniff_worker, daemon=True)
        self._thread.start()
        return True, "Network monitor started (local/educational scope)."

    def stop(self) -> Tuple[bool, str]:
        with self._lock:
            if not self._running:
                return True, "Monitor was not running."
            self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=4.0)
        self._thread = None
        with self._lock:
            self._started_at_iso = None
        return True, "Network monitor stopped."

    def _sniff_worker(self) -> None:
        """Repeated short sniff() calls so we can stop promptly."""
        while True:
            with self._lock:
                running = self._running
            if not running:
                break
            try:
                bpf = self.app.config.get("NETWORK_MONITOR_BPF") or None
                if bpf == "":
                    bpf = None
                iface = self.app.config.get("NETWORK_MONITOR_INTERFACE") or None
                sniff(
                    iface=iface,
                    filter=bpf,
                    prn=self._on_packet,
                    store=False,
                    timeout=2,
                )
            except OSError as exc:
                msg = f"Capture error (permissions or interface?): {exc}"
                logger.warning(msg)
                with self._lock:
                    self._last_error = msg
                time.sleep(2.0)
            except Exception as exc:  # noqa: BLE001 — keep worker alive
                msg = f"Sniffer error: {exc!r}"
                logger.exception("Scapy sniff failed")
                with self._lock:
                    self._last_error = msg
                time.sleep(2.0)

    def _on_packet(self, pkt: Any) -> None:
        """Scapy callback: extract metadata, update buffers, run heuristics."""
        try:
            meta = self._extract_ipv4_meta(pkt)
            if meta is None:
                return
            ts_iso, src, dst, proto, detail, dport = meta
            if not self._passes_local_only_policy(src, dst):
                return
            rec = PacketRecord(
                timestamp_iso=ts_iso,
                src_ip=src,
                dst_ip=dst,
                protocol=proto,
                detail=detail,
            )
            with self._lock:
                self._packets.append(rec)
            now = time.monotonic()
            self._trim_and_record_volume(src, now, ts_iso)
            if proto == "ICMP":
                self._trim_and_record_icmp(src, now, ts_iso)
            if dport is not None:
                self._check_sensitive_port(src, dst, dport, ts_iso)
                self._trim_and_record_portscan(src, dst, dport, now, ts_iso)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Packet handler skipped packet: %s", exc)

    def _extract_ipv4_meta(
        self, pkt: Any
    ) -> Optional[Tuple[str, str, str, str, str, Optional[int]]]:
        if not SCAPY_AVAILABLE or IP not in pkt:
            return None
        ip = pkt[IP]
        src, dst = ip.src, ip.dst
        ts_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        dport: Optional[int] = None
        sport: Optional[int] = None
        if TCP in pkt:
            proto = "TCP"
            sport, dport = int(pkt[TCP].sport), int(pkt[TCP].dport)
            detail = f"{sport} → {dport}"
        elif UDP in pkt:
            proto = "UDP"
            sport, dport = int(pkt[UDP].sport), int(pkt[UDP].dport)
            detail = f"{sport} → {dport}"
        elif ICMP in pkt:
            proto = "ICMP"
            detail = "icmp"
        else:
            proto = ip.proto and str(ip.proto) or "IP"
            detail = "non-TCP/UDP"
        return ts_iso, src, dst, proto, detail, dport

    def _passes_local_only_policy(self, src: str, dst: str) -> bool:
        """When enabled, ignore traffic that does not involve loopback."""
        if not self.app.config.get("NETWORK_MONITOR_LOCAL_ONLY", True):
            return True

        def _loopback(ip: str) -> bool:
            return ip.startswith("127.") or ip in ("0.0.0.0", "::1")

        return _loopback(src) or _loopback(dst)

    def _trim_deque_window(self, dq: Deque[float], now: float, window: float) -> None:
        while dq and now - dq[0] > window:
            dq.popleft()

    def _trim_and_record_volume(self, src: str, now: float, ts_iso: str) -> None:
        with self._lock:
            dq = self._src_times.setdefault(src, deque())
            self._trim_deque_window(dq, now, WINDOW_HIGH_VOLUME_SEC)
            dq.append(now)
            n = len(dq)
        if n >= HIGH_VOLUME_PACKET_THRESHOLD:
            self._raise_event(
                rule="high_packet_rate",
                severity="high",
                src_ip=src,
                summary=f"{n}+ packets in ~{int(WINDOW_HIGH_VOLUME_SEC)}s (same source)",
                ts_iso=ts_iso,
            )

    def _trim_and_record_icmp(self, src: str, now: float, ts_iso: str) -> None:
        with self._lock:
            dq = self._icmp_times.setdefault(src, deque())
            self._trim_deque_window(dq, now, WINDOW_ICMP_SEC)
            dq.append(now)
            n = len(dq)
        if n >= ICMP_BURST_THRESHOLD:
            self._raise_event(
                rule="icmp_burst",
                severity="high",
                src_ip=src,
                summary=f"{n}+ ICMP packets in ~{int(WINDOW_ICMP_SEC)}s",
                ts_iso=ts_iso,
            )

    def _check_sensitive_port(
        self, src: str, dst: str, dport: int, ts_iso: str
    ) -> None:
        if dport not in SENSITIVE_TCP_UDP_PORTS:
            return
        self._raise_event(
            rule="sensitive_port",
            severity="medium",
            src_ip=src,
            summary=f"Traffic to sensitive port {dport} (dst {dst})",
            ts_iso=ts_iso,
        )

    def _trim_and_record_portscan(
        self, src: str, dst: str, dport: int, now: float, ts_iso: str
    ) -> None:
        key = (src, dst)
        with self._lock:
            dq = self._scan_ports.setdefault(key, deque())
            dq.append((now, dport))
            self._trim_deque_window_monotonic(dq, now, WINDOW_PORTSCAN_SEC)
            unique_ports = {p for _, p in dq}
            nu = len(unique_ports)
        if nu >= PORTSCAN_UNIQUE_DPORTS:
            self._raise_event(
                rule="port_scan_pattern",
                severity="critical",
                src_ip=src,
                summary=f"{nu} distinct dports to {dst} in ~{int(WINDOW_PORTSCAN_SEC)}s",
                ts_iso=ts_iso,
            )

    def _trim_deque_window_monotonic(
        self, dq: Deque[Tuple[float, int]], now: float, window: float
    ) -> None:
        while dq and now - dq[0][0] > window:
            dq.popleft()

    def _raise_event(
        self,
        *,
        rule: str,
        severity: str,
        src_ip: str,
        summary: str,
        ts_iso: str,
    ) -> None:
        """Record visible alert and maybe persist to SQLite (rate-limited)."""
        cooldown_key = (rule, src_ip)
        now_wall = time.time()
        with self._lock:
            last = self._db_cooldown.get(cooldown_key, 0.0)
            if now_wall - last < DB_ALERT_COOLDOWN_SEC:
                return
            self._db_cooldown[cooldown_key] = now_wall
            ev = SuspiciousEventRecord(
                timestamp_iso=ts_iso,
                rule=rule,
                severity=severity,
                src_ip=src_ip,
                summary=summary,
            )
            self._events.append(ev)
        # SQLite outside lock so capture thread never blocks on the database.
        self._persist_threat(rule=rule, severity=severity, src_ip=src_ip, summary=summary)

    def _persist_threat(
        self, *, rule: str, severity: str, src_ip: str, summary: str
    ) -> None:
        """Write ThreatLog inside Flask app context (background thread)."""
        try:
            from models import db
            from models.threat_log import ThreatLog

            title = f"[NetMon] {rule.replace('_', ' ').title()}"
            description = (
                f"Automated educational detection ({rule}). {summary}. "
                "Review in context; tune thresholds in services/network_monitor.py."
            )
            category = ThreatLog.CATEGORY_NETWORK_ANOMALY
            with self.app.app_context():
                log = ThreatLog(
                    title=title[:200],
                    description=description,
                    source_ip=src_ip[:45],
                    severity=severity,
                    category=category,
                    created_by_id=None,
                )
                db.session.add(log)
                db.session.commit()
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not persist network threat: %s", exc)
            try:
                with self.app.app_context():
                    db.session.rollback()
            except Exception:
                pass


_monitor_instance: Optional[NetworkMonitorService] = None


def get_network_monitor() -> NetworkMonitorService:
    """Return the process-wide monitor (must call init_network_monitor first)."""
    if _monitor_instance is None:
        raise RuntimeError("Network monitor not initialized.")
    return _monitor_instance


def init_network_monitor(app: Flask) -> NetworkMonitorService:
    """Register the monitor with this app (call once from create_app)."""
    global _monitor_instance
    _monitor_instance = NetworkMonitorService(app)
    return _monitor_instance
