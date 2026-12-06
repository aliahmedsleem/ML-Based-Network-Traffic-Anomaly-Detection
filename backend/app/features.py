"""Shared directional IP packet metadata; not CICFlowMeter-compatible."""
from scapy.all import IP, IPv6, TCP, UDP, ICMP

from .flow_contract import DIRECTIONAL_SCHEMA

SCHEMA_VERSION = DIRECTIONAL_SCHEMA

def packet_features(packet):
    ip = packet.getlayer(IP)
    if ip is None:
        ip = packet.getlayer(IPv6)
    if ip is None:
        return None
    transport = ip.payload
    protocol = "TCP" if isinstance(transport, TCP) else "UDP" if isinstance(transport, UDP) else "ICMP" if isinstance(transport, ICMP) else "OTHER"
    ports = (int(transport.sport), int(transport.dport)) if protocol in ("TCP", "UDP") else (0, 0)
    return (str(ip.src), str(ip.dst), protocol, *ports), len(bytes(ip))
