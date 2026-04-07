"""
PacketPal Explainer — Translates network packets into plain English.

Each protocol handler returns:
  - summary: one-liner for the packet table
  - detail: expandable paragraph with analogy
  - technical: dict of raw technical fields
"""

from scapy.all import (
    IP, IPv6, TCP, UDP, DNS, DNSQR, DNSRR, ICMP, ARP, Ether, Raw, Padding
)
import struct


# ---------------------------------------------------------------------------
#  Helpers
# ---------------------------------------------------------------------------

def _friendly_name(ip):
    """Return a short friendly label for well-known IPs, or the IP itself."""
    known = {
        "8.8.8.8": "Google DNS",
        "8.8.4.4": "Google DNS",
        "1.1.1.1": "Cloudflare DNS",
        "1.0.0.1": "Cloudflare DNS",
        "9.9.9.9": "Quad9 DNS",
        "208.67.222.222": "OpenDNS",
        "208.67.220.220": "OpenDNS",
        "255.255.255.255": "Everyone (broadcast)",
        "0.0.0.0": "No address yet",
    }
    if ip in known:
        return known[ip]
    if ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172."):
        return f"Local device ({ip})"
    return ip


def _port_service(port):
    """Map common ports to service names."""
    services = {
        20: "FTP Data", 21: "FTP", 22: "SSH", 23: "Telnet",
        25: "Email (SMTP)", 53: "DNS", 67: "DHCP Server", 68: "DHCP Client",
        80: "HTTP", 110: "Email (POP3)", 143: "Email (IMAP)",
        443: "HTTPS", 465: "Email (SMTPS)", 587: "Email (SMTP)",
        993: "Email (IMAPS)", 995: "Email (POP3S)",
        3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
        8080: "HTTP (alt)", 8443: "HTTPS (alt)",
    }
    return services.get(port)


def _tcp_flags_str(flags):
    """Convert TCP flags to readable string."""
    flag_map = [
        ("F", "FIN"), ("S", "SYN"), ("R", "RST"), ("P", "PSH"),
        ("A", "ACK"), ("U", "URG"), ("E", "ECE"), ("C", "CWR"),
    ]
    result = []
    flags_str = str(flags)
    for short, long in flag_map:
        if short in flags_str:
            result.append(long)
    return result


# ---------------------------------------------------------------------------
#  Protocol explainers
# ---------------------------------------------------------------------------

def _explain_dns(pkt):
    """Explain DNS queries and responses."""
    dns = pkt[DNS]
    src = pkt[IP].src if pkt.haslayer(IP) else "?"
    dst = pkt[IP].dst if pkt.haslayer(IP) else "?"

    if dns.qr == 0:  # Query
        qname = dns[DNSQR].qname.decode().rstrip(".") if dns.haslayer(DNSQR) else "unknown"
        summary = f"Asked for the address of {qname}"
        detail = (
            f"Your device ({_friendly_name(src)}) asked {_friendly_name(dst)} to look up "
            f"the domain name \"{qname}\".\n\n"
            f"Think of DNS like a phone book. Your computer knows the website name "
            f"\"{qname}\" but needs the actual numeric address (IP) to connect to it. "
            f"So it asks a DNS server to look it up."
        )
        technical = {
            "type": "DNS Query",
            "query": qname,
            "query_type": dns[DNSQR].qtype if dns.haslayer(DNSQR) else "?",
            "server": dst,
        }
    else:  # Response
        qname = dns[DNSQR].qname.decode().rstrip(".") if dns.haslayer(DNSQR) else "unknown"
        answers = []
        if dns.haslayer(DNSRR):
            for i in range(dns.ancount):
                try:
                    rr = dns.an[i] if dns.ancount > 0 else None
                    if rr and hasattr(rr, "rdata"):
                        rdata = rr.rdata
                        if isinstance(rdata, bytes):
                            rdata = rdata.decode(errors="replace")
                        answers.append(str(rdata))
                except Exception:
                    pass

        if answers:
            ans_str = ", ".join(answers[:3])
            summary = f"Resolved {qname} to {ans_str}"
            detail = (
                f"The DNS server ({_friendly_name(src)}) replied with the address for "
                f"\"{qname}\": {ans_str}.\n\n"
                f"Now your computer has the actual address and can connect to the website. "
                f"It's like getting back the phone number after looking up someone's name in the phone book."
            )
        else:
            summary = f"Replied about {qname} (no records)"
            detail = (
                f"The DNS server ({_friendly_name(src)}) replied about \"{qname}\" but "
                f"didn't return any address records. This could mean the domain doesn't exist "
                f"or the particular record type wasn't found."
            )

        technical = {
            "type": "DNS Response",
            "query": qname,
            "answers": answers,
            "answer_count": dns.ancount,
        }

    return summary, detail, technical


def _explain_tcp(pkt):
    """Explain TCP connections."""
    tcp = pkt[TCP]
    src_ip = pkt[IP].src if pkt.haslayer(IP) else "?"
    dst_ip = pkt[IP].dst if pkt.haslayer(IP) else "?"
    flags = _tcp_flags_str(tcp.flags)
    sport = tcp.sport
    dport = tcp.dport

    src_svc = _port_service(sport)
    dst_svc = _port_service(dport)
    service = dst_svc or src_svc or f"port {dport}"

    payload_len = len(tcp.payload) if tcp.payload and not isinstance(tcp.payload, (Padding,)) else 0

    # Check for TLS Client Hello
    if dport == 443 or sport == 443:
        raw = bytes(tcp.payload) if tcp.payload else b""
        if len(raw) > 5 and raw[0] == 0x16:  # TLS handshake
            if len(raw) > 43:
                try:
                    # Extract SNI from Client Hello
                    sni = _extract_tls_sni(raw)
                    if sni:
                        summary = f"Starting encrypted connection to {sni}"
                        detail = (
                            f"Your device is initiating a secure (TLS/HTTPS) connection to {sni}.\n\n"
                            f"This is like two people agreeing on a secret code before passing notes. "
                            f"They first agree on the encryption method, exchange keys, and then "
                            f"everything after that is encrypted and private."
                        )
                        technical = {
                            "type": "TLS Client Hello",
                            "server_name": sni,
                            "src_port": sport,
                            "dst_port": dport,
                        }
                        return summary, detail, technical
                except Exception:
                    pass

            summary = f"Encrypted (TLS) handshake with {_friendly_name(dst_ip)}"
            detail = (
                f"An encrypted (TLS/SSL) handshake is happening between your device and "
                f"{_friendly_name(dst_ip)}.\n\n"
                f"Think of this as two people agreeing on a secret language before having "
                f"a private conversation. Once they agree, nobody eavesdropping can understand them."
            )
            technical = {
                "type": "TLS Handshake",
                "src_port": sport,
                "dst_port": dport,
            }
            return summary, detail, technical

    # TCP flags-based explanation
    if "SYN" in flags and "ACK" not in flags:
        summary = f"Requesting connection to {_friendly_name(dst_ip)} ({service})"
        detail = (
            f"Your device ({_friendly_name(src_ip)}) is knocking on {_friendly_name(dst_ip)}'s door, "
            f"asking to start a conversation on {service}.\n\n"
            f"This is the first step of TCP's 'three-way handshake' — like calling someone "
            f"and waiting for them to pick up. The SYN flag means 'I'd like to talk'."
        )
        technical = {"type": "TCP SYN", "flags": flags, "src_port": sport, "dst_port": dport}

    elif "SYN" in flags and "ACK" in flags:
        summary = f"Connection accepted by {_friendly_name(src_ip)} ({service})"
        detail = (
            f"{_friendly_name(src_ip)} answered the call! They're saying 'Yes, I hear you, "
            f"let's talk'.\n\n"
            f"This is step two of the three-way handshake. The SYN-ACK means 'I acknowledge "
            f"your request and I'm ready to communicate too'."
        )
        technical = {"type": "TCP SYN-ACK", "flags": flags, "src_port": sport, "dst_port": dport}

    elif "FIN" in flags:
        summary = f"Closing connection with {_friendly_name(dst_ip)}"
        detail = (
            f"One side is politely ending the conversation — like saying 'goodbye' and "
            f"hanging up the phone.\n\n"
            f"The FIN flag signals that this side has finished sending data. The other "
            f"side will send its own FIN when it's done too."
        )
        technical = {"type": "TCP FIN", "flags": flags, "src_port": sport, "dst_port": dport}

    elif "RST" in flags:
        summary = f"Connection forcibly reset with {_friendly_name(dst_ip)}"
        detail = (
            f"The connection was abruptly terminated — like someone slamming the phone down.\n\n"
            f"A RST (reset) usually means something went wrong: the port isn't open, "
            f"the connection timed out, or a firewall blocked it."
        )
        technical = {"type": "TCP RST", "flags": flags, "src_port": sport, "dst_port": dport}

    elif payload_len > 0:
        summary = f"Sending {payload_len} bytes of data via {service}"
        detail = (
            f"Data is flowing from {_friendly_name(src_ip)} to {_friendly_name(dst_ip)} "
            f"over {service} ({payload_len} bytes).\n\n"
            f"Think of this as the actual letter being passed after the envelope was opened. "
            f"The connection was already established; now actual content is being transferred."
        )
        technical = {
            "type": "TCP Data", "flags": flags,
            "payload_size": payload_len, "src_port": sport, "dst_port": dport,
        }

    elif "ACK" in flags:
        summary = f"Acknowledged data from {_friendly_name(src_ip)}"
        detail = (
            f"A quick acknowledgment — saying 'Got it!' for data that was received.\n\n"
            f"TCP requires every piece of data to be acknowledged. It's like sending a "
            f"read receipt for every message."
        )
        technical = {"type": "TCP ACK", "flags": flags, "src_port": sport, "dst_port": dport}

    else:
        summary = f"TCP packet [{', '.join(flags)}] to {_friendly_name(dst_ip)}"
        detail = f"A TCP packet with flags: {', '.join(flags)}."
        technical = {"type": "TCP", "flags": flags, "src_port": sport, "dst_port": dport}

    return summary, detail, technical


def _extract_tls_sni(data):
    """Try to extract the SNI (Server Name Indication) from a TLS Client Hello."""
    try:
        if data[0] != 0x16 or data[5] != 0x01:
            return None
        # Skip record header (5) + handshake header (4) + client version (2) + random (32)
        pos = 5 + 4 + 2 + 32
        # Session ID
        sid_len = data[pos]
        pos += 1 + sid_len
        # Cipher suites
        cs_len = struct.unpack("!H", data[pos:pos + 2])[0]
        pos += 2 + cs_len
        # Compression methods
        cm_len = data[pos]
        pos += 1 + cm_len
        # Extensions length
        ext_len = struct.unpack("!H", data[pos:pos + 2])[0]
        pos += 2
        end = pos + ext_len
        while pos < end:
            ext_type = struct.unpack("!H", data[pos:pos + 2])[0]
            ext_data_len = struct.unpack("!H", data[pos + 2:pos + 4])[0]
            if ext_type == 0x0000:  # SNI
                # SNI list length (2) + type (1) + name length (2) + name
                sni_list_pos = pos + 4 + 2 + 1
                name_len = struct.unpack("!H", data[sni_list_pos:sni_list_pos + 2])[0]
                sni = data[sni_list_pos + 2:sni_list_pos + 2 + name_len].decode()
                return sni
            pos += 4 + ext_data_len
    except Exception:
        pass
    return None


def _explain_udp(pkt):
    """Explain UDP packets."""
    udp = pkt[UDP]
    src_ip = pkt[IP].src if pkt.haslayer(IP) else "?"
    dst_ip = pkt[IP].dst if pkt.haslayer(IP) else "?"
    sport = udp.sport
    dport = udp.dport

    # Check for DHCP
    if sport in (67, 68) or dport in (67, 68):
        return _explain_dhcp(pkt)

    svc = _port_service(dport) or _port_service(sport)
    payload_len = len(udp.payload) if udp.payload and not isinstance(udp.payload, (Padding,)) else 0

    summary = f"Sent {payload_len} bytes via UDP to {_friendly_name(dst_ip)}"
    if svc:
        summary += f" ({svc})"

    detail = (
        f"A UDP message from {_friendly_name(src_ip)} to {_friendly_name(dst_ip)} "
        f"({payload_len} bytes).\n\n"
        f"UDP is like sending a postcard — fast and lightweight, but there's no guarantee "
        f"it arrives. Unlike TCP, there's no handshake or delivery confirmation. "
        f"It's used for things where speed matters more than reliability, like video "
        f"streaming, online gaming, or DNS lookups."
    )
    technical = {
        "type": "UDP",
        "src_port": sport,
        "dst_port": dport,
        "payload_size": payload_len,
    }
    return summary, detail, technical


def _explain_dhcp(pkt):
    """Explain DHCP packets."""
    src_ip = pkt[IP].src if pkt.haslayer(IP) else "?"
    dst_ip = pkt[IP].dst if pkt.haslayer(IP) else "?"

    if src_ip == "0.0.0.0":
        summary = "Requesting an IP address (DHCP)"
        detail = (
            f"A device just joined the network and is asking for an IP address.\n\n"
            f"Think of DHCP like checking into a hotel. When you arrive, the front desk "
            f"(DHCP server) assigns you a room number (IP address). Without it, you can't "
            f"receive mail or visitors — similarly, without an IP, the device can't communicate."
        )
    else:
        summary = "DHCP network configuration exchange"
        detail = (
            f"A DHCP exchange between {_friendly_name(src_ip)} and {_friendly_name(dst_ip)}.\n\n"
            f"The DHCP server is managing IP address assignments on the network — like a "
            f"hotel front desk keeping track of which rooms are occupied."
        )

    technical = {"type": "DHCP", "src": src_ip, "dst": dst_ip}
    return summary, detail, technical


def _explain_icmp(pkt):
    """Explain ICMP (ping, traceroute, etc)."""
    icmp = pkt[ICMP]
    src_ip = pkt[IP].src if pkt.haslayer(IP) else "?"
    dst_ip = pkt[IP].dst if pkt.haslayer(IP) else "?"
    icmp_type = icmp.type

    if icmp_type == 8:  # Echo request
        summary = f"Ping request to {_friendly_name(dst_ip)}"
        detail = (
            f"Your device ({_friendly_name(src_ip)}) is pinging {_friendly_name(dst_ip)} — "
            f"basically asking 'Are you there?'\n\n"
            f"A ping is like knocking on someone's door to check if they're home. "
            f"If they respond, you know the connection works and how fast it is."
        )
    elif icmp_type == 0:  # Echo reply
        summary = f"Ping reply from {_friendly_name(src_ip)}"
        detail = (
            f"{_friendly_name(src_ip)} replied to the ping — 'Yes, I'm here!'\n\n"
            f"The server confirmed it's reachable. The time between the request and this "
            f"reply (round-trip time) tells you how fast the connection is."
        )
    elif icmp_type == 3:  # Destination unreachable
        summary = f"Destination unreachable from {_friendly_name(src_ip)}"
        detail = (
            f"{_friendly_name(src_ip)} says the destination can't be reached.\n\n"
            f"It's like getting a 'Return to Sender' on a letter. The network can't find "
            f"a path to deliver the packet to its intended destination."
        )
    elif icmp_type == 11:  # TTL exceeded
        summary = f"TTL exceeded (traceroute hop) from {_friendly_name(src_ip)}"
        detail = (
            f"A router along the path reported back — this is typically part of a traceroute.\n\n"
            f"Traceroute works by sending packets with increasing 'time to live' (TTL) values. "
            f"Each router decrements the TTL; when it hits zero, the router sends this message back, "
            f"revealing its identity. It's like dropping breadcrumbs along a trail."
        )
    else:
        summary = f"ICMP type {icmp_type} from {_friendly_name(src_ip)}"
        detail = f"An ICMP message of type {icmp_type} from {_friendly_name(src_ip)}."

    technical = {
        "type": f"ICMP Type {icmp_type}",
        "src": src_ip,
        "dst": dst_ip,
        "icmp_type": icmp_type,
        "icmp_code": icmp.code,
    }
    return summary, detail, technical


def _explain_arp(pkt):
    """Explain ARP packets."""
    arp = pkt[ARP]

    if arp.op == 1:  # Request
        summary = f"Who has {arp.pdst}? (ARP request)"
        detail = (
            f"A device ({arp.psrc}) is asking the local network: 'Who has the IP address "
            f"{arp.pdst}? Tell me your hardware (MAC) address.'\n\n"
            f"ARP is like shouting in a room: 'Hey, who lives at apartment {arp.pdst}?' "
            f"The device at that IP will respond with its MAC address so they can "
            f"communicate directly on the local network."
        )
    elif arp.op == 2:  # Reply
        summary = f"{arp.psrc} is at {arp.hwsrc} (ARP reply)"
        detail = (
            f"The device at {arp.psrc} is responding: 'That's me! My hardware address "
            f"is {arp.hwsrc}.'\n\n"
            f"Now the requesting device can send data directly to this hardware address. "
            f"It's like getting back the apartment number after asking for someone by name."
        )
    else:
        summary = f"ARP operation {arp.op}"
        detail = f"An ARP packet with operation code {arp.op}."

    technical = {
        "type": f"ARP {'Request' if arp.op == 1 else 'Reply'}",
        "sender_ip": arp.psrc,
        "sender_mac": arp.hwsrc,
        "target_ip": arp.pdst,
        "target_mac": arp.hwdst,
    }
    return summary, detail, technical


# ---------------------------------------------------------------------------
#  HTTP detection (best-effort on port 80 payloads)
# ---------------------------------------------------------------------------

def _try_explain_http(pkt):
    """Try to parse HTTP from TCP payload on port 80."""
    tcp = pkt[TCP]
    if tcp.sport != 80 and tcp.dport != 80:
        return None

    raw = bytes(tcp.payload) if tcp.payload else b""
    if not raw:
        return None

    try:
        text = raw[:500].decode("utf-8", errors="replace")
    except Exception:
        return None

    src_ip = pkt[IP].src if pkt.haslayer(IP) else "?"
    dst_ip = pkt[IP].dst if pkt.haslayer(IP) else "?"

    # HTTP Request
    if text.startswith(("GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ")):
        method = text.split(" ")[0]
        path = text.split(" ")[1] if len(text.split(" ")) > 1 else "/"
        host = ""
        for line in text.split("\r\n"):
            if line.lower().startswith("host:"):
                host = line.split(":", 1)[1].strip()
                break

        target = host + path if host else path
        summary = f"{method} request to {target}"
        detail = (
            f"Your device is making an HTTP {method} request to {target}.\n\n"
            f"This is an unencrypted web request. HTTP is like sending a postcard — "
            f"anyone along the way can read it. That's why most websites now use HTTPS instead."
        )
        technical = {
            "type": f"HTTP {method}",
            "method": method,
            "path": path,
            "host": host,
        }
        return summary, detail, technical

    # HTTP Response
    if text.startswith("HTTP/"):
        parts = text.split(" ", 2)
        status = parts[1] if len(parts) > 1 else "?"
        reason = parts[2].split("\r\n")[0] if len(parts) > 2 else ""
        summary = f"HTTP response: {status} {reason}"
        detail = (
            f"The server ({_friendly_name(src_ip)}) responded with status {status} {reason}.\n\n"
            f"HTTP status codes tell you what happened: 200 means OK, 301 means the page moved, "
            f"404 means not found, and 500 means the server had an error."
        )
        technical = {
            "type": "HTTP Response",
            "status": status,
            "reason": reason,
        }
        return summary, detail, technical

    return None


# ---------------------------------------------------------------------------
#  Main entry point
# ---------------------------------------------------------------------------

def explain_packet(pkt, index=0, base_time=0):
    """
    Given a scapy packet, return a dict suitable for the frontend:
    {
        index, time, src, dst, protocol, protocol_color,
        summary, detail, technical, raw_hex
    }
    """
    timestamp = float(pkt.time) - base_time if hasattr(pkt, "time") else 0

    # Determine src/dst
    if pkt.haslayer(IP):
        src = pkt[IP].src
        dst = pkt[IP].dst
    elif pkt.haslayer(IPv6):
        src = pkt[IPv6].src
        dst = pkt[IPv6].dst
    elif pkt.haslayer(ARP):
        src = pkt[ARP].psrc
        dst = pkt[ARP].pdst
    elif pkt.haslayer(Ether):
        src = pkt[Ether].src
        dst = pkt[Ether].dst
    else:
        src = "?"
        dst = "?"

    # Determine protocol and explanation
    protocol = "Other"
    protocol_color = "#888"
    summary = "Network packet"
    detail = "A network packet was captured."
    technical = {}

    try:
        if pkt.haslayer(DNS):
            protocol = "DNS"
            protocol_color = "#64b5f6"
            summary, detail, technical = _explain_dns(pkt)

        elif pkt.haslayer(ICMP):
            protocol = "ICMP"
            protocol_color = "#ce93d8"
            summary, detail, technical = _explain_icmp(pkt)

        elif pkt.haslayer(ARP):
            protocol = "ARP"
            protocol_color = "#ffb74d"
            summary, detail, technical = _explain_arp(pkt)

        elif pkt.haslayer(TCP):
            # Try HTTP first
            http_result = _try_explain_http(pkt)
            if http_result:
                protocol = "HTTP"
                protocol_color = "#81c784"
                summary, detail, technical = http_result
            else:
                tcp_layer = pkt[TCP]
                if tcp_layer.sport == 443 or tcp_layer.dport == 443:
                    protocol = "TLS"
                    protocol_color = "#4dd0e1"
                else:
                    protocol = "TCP"
                    protocol_color = "#ffab40"
                summary, detail, technical = _explain_tcp(pkt)

        elif pkt.haslayer(UDP):
            udp_layer = pkt[UDP]
            if udp_layer.sport in (67, 68) or udp_layer.dport in (67, 68):
                protocol = "DHCP"
                protocol_color = "#f06292"
            else:
                protocol = "UDP"
                protocol_color = "#a5d6a7"
            summary, detail, technical = _explain_udp(pkt)
        else:
            protocol = "Other"
            summary = f"Unknown protocol packet ({len(pkt)} bytes)"
            detail = (
                f"This packet uses a protocol that PacketPal doesn't recognize yet.\n\n"
                f"Not all network traffic is HTTP or DNS — there are hundreds of protocols "
                f"used for different purposes."
            )
    except Exception as e:
        summary = f"Packet (parse error)"
        detail = f"PacketPal couldn't fully parse this packet: {str(e)}"

    # Raw hex (first 128 bytes)
    try:
        raw_hex = bytes(pkt)[:128].hex()
    except Exception:
        raw_hex = ""

    return {
        "index": index,
        "time": round(timestamp, 4),
        "src": src,
        "dst": dst,
        "src_label": _friendly_name(src),
        "dst_label": _friendly_name(dst),
        "protocol": protocol,
        "protocol_color": protocol_color,
        "length": len(pkt),
        "summary": summary,
        "detail": detail,
        "technical": technical,
        "raw_hex": raw_hex,
    }
