from collections import defaultdict
from .base_extractor import BasePCAPExtractor

try:
    from scapy.all import IP, IPv6, TCP, UDP, ICMP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


class IpStatsExtractor(BasePCAPExtractor):
    """
    Summarizes IP conversation statistics, protocol distributions, and active port counts.
    """

    def __init__(self, context):
        super().__init__(context)
        self.ip_conversations = defaultdict(lambda: {"packets": 0, "bytes": 0})
        self.protocols = defaultdict(int)
        self.ports = defaultdict(int)
        self.packet_count = 0

    def process_packet(self, pkt):
        self.packet_count += 1
        pkt_len = len(pkt)
        src = None
        dst = None

        if pkt.haslayer(IP):
            src = pkt[IP].src
            dst = pkt[IP].dst
        elif pkt.haslayer(IPv6):
            src = pkt[IPv6].src
            dst = pkt[IPv6].dst

        if src and dst:
            pair = f"{src} <-> {dst}"
            self.ip_conversations[pair]["packets"] += 1
            self.ip_conversations[pair]["bytes"] += pkt_len

        if pkt.haslayer(TCP):
            self.protocols["TCP"] += 1
            self.ports[pkt[TCP].dport] += 1
        elif pkt.haslayer(UDP):
            self.protocols["UDP"] += 1
            self.ports[pkt[UDP].dport] += 1
        elif pkt.haslayer(ICMP):
            self.protocols["ICMP"] += 1

    def get_result(self):
        formatted_convs = [
            {"conversation": key, "packets": value["packets"], "bytes": value["bytes"]}
            for key, value in sorted(
                self.ip_conversations.items(),
                key=lambda item: item[1]["bytes"],
                reverse=True
            )
        ]

        stats_data = {
            "total_packets": self.packet_count,
            "protocol_distribution": dict(self.protocols),
            "top_destination_ports": dict(sorted(self.ports.items(), key=lambda item: item[1], reverse=True)[:10]),
            "conversations": formatted_convs[:50]
        }

        return self.build_result(
            artifact="IP_Stats",
            status="SUCCESS",
            count=self.packet_count,
            message=f"Analyzed {self.packet_count} packets across {len(self.ip_conversations)} conversations.",
            data=stats_data
        )

    def extract(self):
        if not SCAPY_AVAILABLE:
            return self.build_result(
                artifact="IP_Stats",
                status="FAILED",
                message="Scapy is not installed."
            )

        try:
            for pkt in self.context.iter_packets():
                self.process_packet(pkt)
            return self.get_result()
        except Exception as e:
            return self.build_result(
                artifact="IP_Stats",
                status="FAILED",
                message=f"Error reading PCAP: {e}"
            )
