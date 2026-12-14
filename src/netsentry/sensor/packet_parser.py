
from scapy.all import IP, TCP, UDP


def parse_packet(packet):
    """
    Convert a Scapy packet into a structured network event.
    """

    if IP not in packet:
        return None

    ip_layer = packet[IP]

    event = {
        "src_ip": ip_layer.src,
        "dst_ip": ip_layer.dst,
        "protocol": "OTHER",
        "src_port": None,
        "dst_port": None,
        "tcp_flags": None,
        "packet_size": len(packet),
    }

    if TCP in packet:
        event["protocol"] = "TCP"
        event["src_port"] = packet[TCP].sport
        event["dst_port"] = packet[TCP].dport
        # Flag letters as Scapy renders them, e.g. "S", "SA", "PA", "FA", "R"
        event["tcp_flags"] = str(packet[TCP].flags)

    elif UDP in packet:
        event["protocol"] = "UDP"
        event["src_port"] = packet[UDP].sport
        event["dst_port"] = packet[UDP].dport

    return event
