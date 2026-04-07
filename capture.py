"""
PacketPal Live Capture — Real-time packet sniffing using Scapy.
Runs in a background thread, emits packets via a callback.
"""

import threading
from scapy.all import AsyncSniffer, get_if_list, conf
from explainer import explain_packet


class LiveCapture:
    def __init__(self, on_packet=None):
        """
        on_packet: callback(packet_dict) called for each captured packet.
        """
        self.on_packet = on_packet
        self.sniffer = None
        self.running = False
        self.paused = False
        self.packet_count = 0
        self.base_time = None
        self._lock = threading.Lock()

    @staticmethod
    def list_interfaces():
        """Return a list of available network interfaces."""
        try:
            ifaces = get_if_list()
            # Filter out loopback duplicates, keep useful ones
            return sorted(set(ifaces))
        except Exception:
            return ["en0", "lo0"]

    def start(self, interface="en0", bpf_filter=None):
        """Start live capture on the given interface."""
        if self.running:
            return

        self.packet_count = 0
        self.base_time = None
        self.running = True
        self.paused = False

        kwargs = {
            "iface": interface,
            "prn": self._handle_packet,
            "store": False,
        }
        if bpf_filter:
            kwargs["filter"] = bpf_filter

        try:
            self.sniffer = AsyncSniffer(**kwargs)
            self.sniffer.start()
        except PermissionError:
            self.running = False
            raise PermissionError(
                "Live capture requires root/sudo privileges. "
                "Run with: sudo python3 app.py"
            )
        except Exception as e:
            self.running = False
            raise e

    def stop(self):
        """Stop the live capture."""
        self.running = False
        if self.sniffer:
            try:
                self.sniffer.stop()
            except Exception:
                pass
            self.sniffer = None

    def pause(self):
        """Pause/unpause capture (packets still captured but not emitted)."""
        self.paused = not self.paused
        return self.paused

    def _handle_packet(self, pkt):
        """Called by scapy for each captured packet."""
        if not self.running or self.paused:
            return

        with self._lock:
            if self.base_time is None:
                self.base_time = float(pkt.time)

            result = explain_packet(pkt, self.packet_count, self.base_time)
            self.packet_count += 1

        if self.on_packet:
            self.on_packet(result)
