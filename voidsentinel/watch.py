"""
VOID SENTINEL - Hardened Live Monitoring Engine ("VOID WATCH")
Author: CipherGhost
License: MIT

Three read-only background monitors:
  1. PacketMonitor     - live packet capture + protocol stats (optional: scapy)
  2. ConnectionMonitor - diffs active inet connections to surface NEW ones (optional: psutil)
  3. ProcessMonitor    - diffs running processes to surface NEW ones (optional: psutil)

Security hardening:
  - Read-only passive monitoring (zero packet injection, zero process tampering)
  - Control-character sanitization on all packet/DNS/process strings (stops terminal escape injection)
  - Bounded seen-caches (prevents unbounded RAM growth during long Watch sessions)
  - IPv4 + IPv6 safe layer handling
  - Thread-safe snapshots and instant Event-based shutdown
"""

import re
import threading
from collections import deque
from datetime import datetime

try:
    import psutil
except ImportError:
    psutil = None

try:
    from scapy.all import AsyncSniffer
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False


SUSPICIOUS_PORTS = frozenset({4444, 1337, 31337, 6667, 12345, 54321})
_CTRL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _clean_text(value, maxlen=160):
    """Strips control/ANSI characters and bounds length to prevent terminal spoofing."""
    text = _CTRL_CHARS.sub(" ", str(value if value is not None else ""))
    text = " ".join(text.split())
    return text[:maxlen]


class _BoundedSeenSet:
    """Thread-local bounded set to prevent unbounded memory growth."""

    def __init__(self, maxlen=5000):
        self._order = deque()
        self._items = set()
        self._maxlen = maxlen

    def add_if_new(self, item):
        if item in self._items:
            return False
        if len(self._order) >= self._maxlen:
            oldest = self._order.popleft()
            self._items.discard(oldest)
        self._items.add(item)
        self._order.append(item)
        return True


class Event:
    def __init__(self, kind, summary, detail="", flagged=False):
        self.kind = kind          # 'packet' | 'connection' | 'process'
        self.summary = _clean_text(summary, maxlen=180)
        self.detail = _clean_text(detail, maxlen=140)
        self.flagged = bool(flagged)
        self.timestamp = datetime.now().strftime("%H:%M:%S")


class PacketMonitor:
    """Live passive packet capture with rolling protocol counts."""

    def __init__(self, maxlen=200):
        self.events = deque(maxlen=maxlen)
        self.protocol_counts = {}
        self._sniffer = None
        self._lock = threading.Lock()
        self.available = SCAPY_AVAILABLE
        self.error = None if SCAPY_AVAILABLE else "scapy not installed or no raw socket permission"

    def _endpoints(self, pkt):
        if pkt.haslayer("IP"):
            return pkt["IP"].src, pkt["IP"].dst
        if pkt.haslayer("IPv6"):
            return pkt["IPv6"].src, pkt["IPv6"].dst
        return "?", "?"

    def _on_packet(self, pkt):
        try:
            proto = "OTHER"
            flagged = False
            detail = ""

            if pkt.haslayer("DNS") and pkt.haslayer("DNSQR"):
                raw_q = pkt["DNSQR"].qname
                qname = raw_q.decode("utf-8", errors="replace") if isinstance(raw_q, (bytes, bytearray)) else str(raw_q or "")
                qname = _clean_text(qname, maxlen=120)
                proto = "DNS"
                if len(qname) > 50:
                    flagged = True
                    detail = f"unusually long DNS query ({len(qname)} chars) - heuristic check"
                summary = f"DNS query: {qname[:70]}"
            elif pkt.haslayer("TCP"):
                proto = "TCP"
                src, dst = self._endpoints(pkt)
                sport = int(pkt["TCP"].sport)
                dport = int(pkt["TCP"].dport)
                if dport in SUSPICIOUS_PORTS or sport in SUSPICIOUS_PORTS:
                    flagged = True
                    hit = dport if dport in SUSPICIOUS_PORTS else sport
                    detail = f"port {hit} is commonly associated with C2/backdoor traffic (heuristic)"
                summary = f"TCP {src}:{sport} -> {dst}:{dport}"
            elif pkt.haslayer("UDP"):
                proto = "UDP"
                src, dst = self._endpoints(pkt)
                summary = f"UDP {src}:{int(pkt['UDP'].sport)} -> {dst}:{int(pkt['UDP'].dport)}"
            elif pkt.haslayer("ICMP") or pkt.haslayer("ICMPv6EchoRequest") or pkt.haslayer("ICMPv6EchoReply"):
                proto = "ICMP"
                src, dst = self._endpoints(pkt)
                summary = f"ICMP {src} -> {dst}"
            else:
                summary = _clean_text(pkt.summary(), maxlen=120)

            with self._lock:
                self.protocol_counts[proto] = self.protocol_counts.get(proto, 0) + 1
                self.events.append(Event("packet", summary, detail, flagged))
        except Exception:
            pass  # malformed/unsupported packet layers - skip safely

    def start(self):
        if not self.available:
            return
        try:
            self._sniffer = AsyncSniffer(prn=self._on_packet, store=False)
            self._sniffer.start()
        except Exception as e:
            with self._lock:
                self.available = False
                self.error = _clean_text(e, maxlen=120)

    def stop(self):
        if self._sniffer:
            try:
                self._sniffer.stop()
            except Exception:
                pass
            self._sniffer = None

    def snapshot(self):
        with self._lock:
            return list(self.events), dict(self.protocol_counts)


class ConnectionMonitor:
    """Polls active inet connections and surfaces only newly observed ones."""

    def __init__(self, interval=2.0, maxlen=200):
        self.interval = max(0.5, float(interval))
        self.events = deque(maxlen=maxlen)
        self._seen = _BoundedSeenSet(maxlen=5000)
        self._lock = threading.Lock()
        self._stop_flag = threading.Event()
        self._thread = None
        self.available = psutil is not None
        self.error = None if psutil else "psutil not installed"

    def _poll_loop(self):
        while not self._stop_flag.is_set():
            try:
                conns = psutil.net_connections(kind="inet")
                for c in conns:
                    if self._stop_flag.is_set():
                        break
                    if not c.raddr or not c.laddr:
                        continue
                    key = (c.laddr.ip, c.laddr.port, c.raddr.ip, c.raddr.port, c.status)
                    if not self._seen.add_if_new(key):
                        continue

                    proc_name = ""
                    if c.pid:
                        try:
                            proc_name = psutil.Process(c.pid).name()
                        except Exception:
                            proc_name = f"pid:{c.pid}"

                    flagged = c.raddr.port in SUSPICIOUS_PORTS
                    detail = f"port {c.raddr.port} is commonly associated with C2/backdoor traffic (heuristic)" if flagged else ""
                    summary = f"{proc_name or '?'}: {c.laddr.ip}:{c.laddr.port} -> {c.raddr.ip}:{c.raddr.port} [{c.status}]"

                    with self._lock:
                        self.events.append(Event("connection", summary, detail, flagged))
            except Exception as e:
                with self._lock:
                    self.error = _clean_text(e, maxlen=120)
            self._stop_flag.wait(self.interval)

    def start(self):
        if not self.available:
            return
        self._stop_flag.clear()
        self._thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop_flag.set()

    def snapshot(self):
        with self._lock:
            return list(self.events)


class ProcessMonitor:
    """Polls running processes and surfaces only newly spawned ones."""

    def __init__(self, interval=1.5, maxlen=200):
        self.interval = max(0.5, float(interval))
        self.events = deque(maxlen=maxlen)
        self._seen = _BoundedSeenSet(maxlen=5000)
        self._lock = threading.Lock()
        self._stop_flag = threading.Event()
        self._thread = None
        self.available = psutil is not None
        self.error = None if psutil else "psutil not installed"

    def _poll_loop(self):
        # Prime seen set so pre-existing processes do not flood the feed
        try:
            for p in psutil.process_iter(["pid"]):
                self._seen.add_if_new(p.info["pid"])
        except Exception:
            pass

        while not self._stop_flag.is_set():
            try:
                for p in psutil.process_iter(["pid", "name", "cmdline"]):
                    if self._stop_flag.is_set():
                        break
                    pid = p.info.get("pid")
                    if pid is None or not self._seen.add_if_new(pid):
                        continue
                    name = p.info.get("name", "?")
                    cmdline = " ".join(p.info.get("cmdline") or [])[:100]
                    summary = f"PID {pid}: {name} {cmdline}"
                    with self._lock:
                        self.events.append(Event("process", summary, "", False))
            except Exception as e:
                with self._lock:
                    self.error = _clean_text(e, maxlen=120)
            self._stop_flag.wait(self.interval)

    def start(self):
        if not self.available:
            return
        self._stop_flag.clear()
        self._thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop_flag.set()

    def snapshot(self):
        with self._lock:
            return list(self.events)


class WatchSession:
    """Starts and stops all three passive monitors together."""

    def __init__(self):
        self.packets = PacketMonitor()
        self.connections = ConnectionMonitor()
        self.processes = ProcessMonitor()

    def start(self):
        self.packets.start()
        self.connections.start()
        self.processes.start()

    def stop(self):
        self.packets.stop()
        self.connections.stop()
        self.processes.stop()
