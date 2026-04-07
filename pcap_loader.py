"""
PacketPal PCAP Loader — Load and parse .pcap/.pcapng files.
"""

from scapy.all import rdpcap
from explainer import explain_packet


def load_pcap(filepath):
    """
    Load a pcap file and return a list of explained packet dicts.
    """
    try:
        packets = rdpcap(filepath)
    except Exception as e:
        raise ValueError(f"Failed to load pcap file: {e}")

    if not packets:
        return []

    base_time = float(packets[0].time)
    results = []
    for i, pkt in enumerate(packets):
        result = explain_packet(pkt, i, base_time)
        results.append(result)

    return results
