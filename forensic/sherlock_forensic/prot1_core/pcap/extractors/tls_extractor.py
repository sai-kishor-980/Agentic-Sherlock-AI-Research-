from .base_extractor import BasePCAPExtractor

try:
    from scapy.all import TCP, IP, IPv6, Raw
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


class TlsExtractor(BasePCAPExtractor):
    """
    Extracts TLS SNI (Server Name Indication) domain names from Client Hello handshakes.
    """

    def __init__(self, context):
        super().__init__(context)
        self.tls_records = []

    def process_packet(self, pkt):
        if pkt.haslayer(TCP) and pkt.haslayer(Raw):
            payload = pkt[Raw].load

            if len(payload) > 43 and payload[0] == 0x16 and payload[1] == 0x03 and payload[5] == 0x01:
                try:
                    sni_name = self._parse_sni(payload)
                    if sni_name:
                        ip_src = pkt[IP].src if pkt.haslayer(IP) else (pkt[IPv6].src if pkt.haslayer(IPv6) else "")
                        ip_dst = pkt[IP].dst if pkt.haslayer(IP) else (pkt[IPv6].dst if pkt.haslayer(IPv6) else "")
                        port_dst = pkt[TCP].dport

                        self.tls_records.append({
                            "src_ip": ip_src,
                            "dst_ip": ip_dst,
                            "dst_port": port_dst,
                            "sni_server_name": sni_name
                        })
                except Exception:
                    return

    def get_result(self):
        status = "SUCCESS" if self.tls_records else "SKIPPED"
        return self.build_result(
            artifact="TLS",
            status=status,
            count=len(self.tls_records),
            message=f"Extracted {len(self.tls_records)} TLS SNI records.",
            data=self.tls_records
        )

    def extract(self):
        if not SCAPY_AVAILABLE:
            return self.build_result(
                artifact="TLS",
                status="FAILED",
                message="Scapy is not installed."
            )

        try:
            for pkt in self.context.iter_packets():
                self.process_packet(pkt)
            return self.get_result()
        except Exception as e:
            return self.build_result(
                artifact="TLS",
                status="FAILED",
                message=f"Error reading PCAP: {e}"
            )

    def _parse_sni(self, payload):
        # Locate Extension Type 0x0000 (server_name) in TLS Client Hello bytes
        try:
            pos = 43  # Skip fixed header fields
            if pos >= len(payload):
                return None

            session_id_len = payload[pos]
            pos += 1 + session_id_len
            if pos + 2 > len(payload):
                return None

            cipher_len = int.from_bytes(payload[pos:pos+2], "big")
            pos += 2 + cipher_len
            if pos >= len(payload):
                return None

            comp_len = payload[pos]
            pos += 1 + comp_len
            if pos + 2 > len(payload):
                return None

            ext_len = int.from_bytes(payload[pos:pos+2], "big")
            pos += 2
            end_ext = pos + ext_len

            while pos + 4 <= end_ext and pos + 4 <= len(payload):
                ext_type = int.from_bytes(payload[pos:pos+2], "big")
                ext_data_len = int.from_bytes(payload[pos+2:pos+4], "big")
                pos += 4

                if ext_type == 0:  # SNI extension
                    if pos + 5 <= len(payload):
                        name_len = int.from_bytes(payload[pos+3:pos+5], "big")
                        name_bytes = payload[pos+5:pos+5+name_len]
                        return name_bytes.decode("utf-8", errors="ignore")
                pos += ext_data_len
        except Exception:
            pass
        return None
