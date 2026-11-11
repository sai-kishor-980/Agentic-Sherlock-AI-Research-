import math
from .base_extractor import BasePCAPExtractor

try:
    from scapy.all import DNS, DNSQR, DNSRR, IP, IPv6, UDP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


def calculate_entropy(domain):
    if not domain:
        return 0.0
    probabilities = [float(domain.count(c)) / len(domain) for c in set(domain)]
    return -sum(p * math.log2(p) for p in probabilities)


class DnsExtractor(BasePCAPExtractor):
    """
    Extracts DNS queries and responses from PCAP network captures.
    Detects high-entropy domains (potential DGA / Command & Control channels).
    """

    def __init__(self, context):
        super().__init__(context)
        self.dns_records = []

    def process_packet(self, pkt):
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            ip_src = pkt[IP].src if pkt.haslayer(IP) else (pkt[IPv6].src if pkt.haslayer(IPv6) else "")
            ip_dst = pkt[IP].dst if pkt.haslayer(IP) else (pkt[IPv6].dst if pkt.haslayer(IPv6) else "")

            dns_layer = pkt[DNS]
            query_name = dns_layer.qd.qname.decode("utf-8", errors="ignore").rstrip(".") if dns_layer.qd else ""
            query_type = dns_layer.qd.qtype if dns_layer.qd else 0

            entropy = calculate_entropy(query_name)
            suspicious_dga = entropy > 3.8 and len(query_name) > 12

            answers = []
            if dns_layer.an:
                for i    in range(dns_layer.ancount):
                    try:
                        rr = dns_layer.an[i]
                    except (IndexError, TypeError):
                        break
                    if hasattr(rr, "rdata"):
                        rdata = rr.rdata
                        if isinstance(rdata, bytes):
                            rdata = rdata.decode("utf-8", errors="ignore")
                        answers.append(str(rdata))

            self.dns_records.append({
                "src_ip": ip_src,
                "dst_ip": ip_dst,
                "query": query_name,
                "query_type": query_type,
                "entropy": round(entropy, 2),
                "suspicious_dga": suspicious_dga,
                "answers": answers
            })

    def get_result(self):
        status = "SUCCESS" if self.dns_records else "SKIPPED"
        return self.build_result(
            artifact="DNS",
            status=status,
            count=len(self.dns_records),
            message=f"Extracted {len(self.dns_records)} DNS queries.",
            data=self.dns_records
        )

    def extract(self):
        if not SCAPY_AVAILABLE:
            return self.build_result(
                artifact="DNS",
                status="FAILED",
                message="Scapy is not installed."
            )

        try:
            for pkt in self.context.iter_packets():
                self.process_packet(pkt)
            return self.get_result()
        except Exception as e:
            return self.build_result(
                artifact="DNS",
                status="FAILED",
                message=f"Error reading PCAP: {e}"
            )
