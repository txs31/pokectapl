<p align="center">
  <img src="https://img.shields.io/badge/python-3.9+-3776ab?style=flat-square&logo=python&logoColor=white" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/flask-socketio-000000?style=flat-square&logo=flask&logoColor=white" alt="Flask-SocketIO">
  <img src="https://img.shields.io/badge/scapy-packet%20analysis-2c3e50?style=flat-square" alt="Scapy">
  <img src="https://img.shields.io/badge/license-MIT-orange?style=flat-square" alt="MIT License">
</p>

<h1 align="center">&#9671; PacketPal</h1>

<p align="center">
  <strong>Wireshark for Humans</strong><br>
  A network traffic analyzer that explains every packet in plain English.<br>
  No jargon. No hex dumps. Just clear, human-readable explanations.
</p>

---

<p align="center">
  <img src="screenshots/main-ui.png" alt="PacketPal main interface showing live packet capture with color-coded protocols" width="800">
</p>

---

## The Problem

Wireshark is powerful, but it shows you this:

```
Frame 42: 89 bytes on wire (712 bits), 89 bytes captured
Ethernet II, Src: 00:1a:2b:3c:4d:5e, Dst: ff:ff:ff:ff:ff:ff
Internet Protocol Version 4, Src: 192.168.1.100, Dst: 8.8.8.8
User Datagram Protocol, Src Port: 52341, Dst Port: 53
Domain Name System (query) - Standard query 0x1a2b A github.com
```

**PacketPal shows you this instead:**

> **Asked for the address of github.com**
>
> Your device asked Google DNS to look up the domain name "github.com".
> Think of DNS like a phone book. Your computer knows the website name but needs the actual numeric address (IP) to connect to it.

---

## Features

| Feature | Description |
|---|---|
| **Plain English summaries** | Every packet gets a one-liner like "Your laptop asked Google for the address of youtube.com" |
| **Expandable explanations** | Click any packet for a detailed paragraph with real-world analogies |
| **Live capture** | Real-time packet sniffing from any network interface |
| **PCAP file support** | Upload and analyze `.pcap` / `.pcapng` files |
| **Protocol detection** | DNS, HTTP, HTTPS/TLS, TCP, UDP, ICMP, ARP, DHCP |
| **Smart filtering** | Search by text or filter by protocol with one click |
| **Color-coded protocols** | Each protocol has its own color for instant visual scanning |
| **Technical details** | Expandable raw data for when you need the actual numbers |
| **Hex viewer** | Collapsible hex dump for each packet |
| **Dark UI** | Clean, professional dark theme |

<p align="center">
  <img src="screenshots/header.png" alt="PacketPal header with interface selector, protocol filters, and controls" width="800">
  <br>
  <em>Interface selector, protocol filter buttons, and capture controls</em>
</p>

---

## Quick Start

### 1. Install dependencies

```bash
pip3 install -r requirements.txt
```

### 2. Run the server

```bash
# For pcap file analysis only (no root needed):
python3 app.py 8888

# For live network capture (requires root):
sudo python3 app.py 8888
```

You can use any port — just pass it as an argument. Default is `5000` but that's often taken by AirPlay on macOS.

> **Avoid ports** 5060, 5061, 6000–6063 — Chrome blocks these as unsafe.

### 3. Open in browser

```
http://127.0.0.1:8888
```

### 4. Try it out

Click **"Load Sample"** to see PacketPal in action with the bundled demo data.

---

## Supported Protocols

PacketPal recognizes and explains the following protocols:

| Protocol | Badge Color | What it explains |
|---|---|---|
| **DNS** | Blue | Domain name lookups — queries and responses |
| **HTTP** | Green | Web requests, methods (GET/POST), response codes |
| **TLS/HTTPS** | Cyan | Encrypted connections, TLS handshakes, SNI extraction |
| **TCP** | Orange | Connection handshakes (SYN/ACK), data transfer, teardown (FIN) |
| **UDP** | Light Green | Connectionless messages, fire-and-forget data |
| **ICMP** | Purple | Ping requests/replies, traceroute, unreachable destinations |
| **ARP** | Amber | MAC address resolution on the local network |
| **DHCP** | Pink | IP address assignment and network configuration |

Unrecognized protocols get a graceful fallback with whatever information is available.

---

## How It Works

```
┌─────────────┐    ┌──────────────┐    ┌──────────────┐    ┌───────────┐
│  Network     │───>│  Scapy       │───>│  Explainer   │───>│  Browser  │
│  Interface   │    │  Capture     │    │  Engine      │    │  UI       │
│  or .pcap    │    │  & Parse     │    │  (Plain      │    │  (Real-   │
│  file        │    │              │    │   English)   │    │   time)   │
└─────────────┘    └──────────────┘    └──────────────┘    └───────────┘
                                             │
                                    Translates protocols
                                    into human language
                                    with analogies
```

1. **Capture** — Scapy sniffs packets from a network interface or loads them from a `.pcap` file
2. **Parse** — Each packet is dissected into its protocol layers (Ethernet, IP, TCP, etc.)
3. **Explain** — The explainer engine translates each packet into:
   - A one-liner summary for the packet table
   - A detailed paragraph with real-world analogies
   - Technical details for those who want the raw data
4. **Display** — Packets stream to the browser in real-time via WebSocket

---

## UI Layout

```
┌──────────────────────────────────────────────────────┐
│  PacketPal     [Interface ▼] [▶ Start] [Upload] [...] │  <- Controls
├──────────────────────────────────────────────────────┤
│  Filter: [________] [DNS] [HTTP] [TCP] [TLS] [...]    │  <- Filters
├────────────────────────────────────┬─────────────────┤
│  # │ Time │ Flow │ Proto │ What   │  Detail Panel    │
│  1 │ 0.00 │ A→B  │ DNS   │ Asked  │                  │
│  2 │ 0.02 │ B→A  │ DNS   │ Got IP │  What happened   │
│  3 │ 0.03 │ A→C  │ TCP   │ Knock  │  In plain English│
│  ...                              │  Technical data   │
│                                   │  Raw hex dump     │
└────────────────────────────────────┴─────────────────┘
```

---

## Keyboard Shortcuts

| Key | Action |
|---|---|
| `Esc` | Close detail panel |
| `Ctrl/Cmd + K` | Focus search bar |

---

## Project Structure

```
packetpal/
├── app.py                  # Flask server + SocketIO + API routes
├── capture.py              # Live capture engine (Scapy AsyncSniffer)
├── pcap_loader.py          # PCAP file loader and parser
├── explainer.py            # The brain — protocol → plain English
├── requirements.txt        # Python dependencies
├── sample.pcap             # Bundled demo pcap (21 packets)
├── static/
│   ├── css/
│   │   └── styles.css      # Dark theme UI styles
│   └── js/
│       ├── app.js          # Main controller + WebSocket client
│       ├── packets.js      # Packet table rendering + filtering
│       └── detail.js       # Detail panel + hex viewer
├── templates/
│   └── index.html          # Single-page Jinja2 template
├── LICENSE                 # MIT License
└── README.md
```

---

## Why Root / Sudo?

Live packet capture requires **raw socket access**, which is a privileged operation on all operating systems. This is the same reason Wireshark asks for elevated permissions.

- **With sudo**: Full functionality — live capture + pcap file loading
- **Without sudo**: Pcap file analysis only (upload or load sample)

PacketPal never modifies network traffic. It only observes (read-only sniffing).

---

## Requirements

- Python 3.9+
- Flask >= 2.3
- Flask-SocketIO >= 5.3
- Scapy >= 2.5

---

## License

[MIT](LICENSE) — use it however you want.

---

<p align="center">
  <strong>PacketPal</strong> — Because network traffic shouldn't require a PhD to understand.
</p>
