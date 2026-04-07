#!/usr/bin/env python3
"""
PacketPal — Wireshark for Humans.
Flask + SocketIO server for real-time packet capture and analysis.
"""

import os
import tempfile
from flask import Flask, render_template, request, jsonify
from flask_socketio import SocketIO, emit
from capture import LiveCapture
from pcap_loader import load_pcap

app = Flask(__name__)
app.config["SECRET_KEY"] = os.urandom(24)
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50MB max upload

socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

# Global capture instance
capture = LiveCapture()

SAMPLE_PCAP = os.path.join(os.path.dirname(__file__), "sample.pcap")


# ---------------------------------------------------------------------------
#  Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/interfaces")
def list_interfaces():
    """Return available network interfaces."""
    ifaces = LiveCapture.list_interfaces()
    wifi = LiveCapture.get_wifi_interface()
    return jsonify({"interfaces": ifaces, "wifi": wifi})


@app.route("/api/upload", methods=["POST"])
def upload_pcap():
    """Upload and parse a .pcap file."""
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    f = request.files["file"]
    if not f.filename:
        return jsonify({"error": "No file selected"}), 400

    # Save to temp file
    suffix = ".pcapng" if f.filename.endswith(".pcapng") else ".pcap"
    tmp = tempfile.NamedTemporaryFile(suffix=suffix, delete=False)
    try:
        f.save(tmp.name)
        packets = load_pcap(tmp.name)
        return jsonify({"packets": packets, "count": len(packets)})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": f"Failed to parse file: {e}"}), 500
    finally:
        os.unlink(tmp.name)


@app.route("/api/sample")
def load_sample():
    """Load the bundled sample pcap file."""
    if not os.path.exists(SAMPLE_PCAP):
        return jsonify({"error": "Sample file not found"}), 404
    try:
        packets = load_pcap(SAMPLE_PCAP)
        return jsonify({"packets": packets, "count": len(packets)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
#  WebSocket events
# ---------------------------------------------------------------------------

@socketio.on("start_capture")
def handle_start_capture(data):
    """Start live packet capture."""
    interface = data.get("interface", "en0")
    bpf_filter = data.get("filter")

    def on_packet(packet_dict):
        socketio.emit("packet", packet_dict)

    try:
        capture.on_packet = on_packet
        capture.start(interface=interface, bpf_filter=bpf_filter)
        emit("capture_status", {"status": "running", "interface": interface})
    except PermissionError as e:
        emit("capture_error", {"error": str(e)})
    except Exception as e:
        emit("capture_error", {"error": f"Capture failed: {e}"})


@socketio.on("stop_capture")
def handle_stop_capture():
    """Stop live packet capture."""
    capture.stop()
    emit("capture_status", {"status": "stopped"})


@socketio.on("pause_capture")
def handle_pause_capture():
    """Pause/unpause live capture."""
    paused = capture.pause()
    emit("capture_status", {"status": "paused" if paused else "running"})


# ---------------------------------------------------------------------------
#  Main
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
    is_root = os.geteuid() == 0

    print(f"""
    ╔══════════════════════════════════════════╗
    ║         PacketPal - Wireshark for Humans ║
    ╠══════════════════════════════════════════╣
    ║  Server:  http://localhost:{port:<14}║
    ║  Root:    {'Yes (live capture OK)' if is_root else 'No (load pcap files only)':<23}║
    ╚══════════════════════════════════════════╝
    """)

    if not is_root:
        print("  Tip: Run with 'sudo python3 app.py' to enable live capture.\n")

    socketio.run(app, host="0.0.0.0", port=port, debug=False, allow_unsafe_werkzeug=True)
