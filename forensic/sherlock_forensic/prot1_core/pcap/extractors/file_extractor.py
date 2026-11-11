import re
from pathlib import Path
from .base_extractor import BasePCAPExtractor

try:
    from scapy.all import TCP, Raw
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


class FileExtractor(BasePCAPExtractor):
    """
    Carves transferred files or HTTP payloads from PCAP packets.
    """

    def __init__(self, context):
        super().__init__(context)
        self.carved_dir = self.output_dir / "carved_files"
        self.carved_dir.mkdir(parents=True, exist_ok=True)
        self.carved_files = []
        self.file_counter = 0

    def process_packet(self, pkt):
        if pkt.haslayer(TCP) and pkt.haslayer(Raw):
            payload = pkt[Raw].load

            if payload.startswith(b"HTTP/1.") and b"200 OK" in payload:
                parts = payload.split(b"\r\n\r\n", 1)
                if len(parts) == 2:
                    headers, body = parts
                    headers_str = headers.decode("utf-8", errors="ignore")

                    filename = f"carved_file_{self.file_counter}.bin"
                    fn_match = re.search(r'filename="?([^";\r\n]+)"?', headers_str, re.IGNORECASE)
                    if fn_match:
                        filename = fn_match.group(1).strip()

                    if body:
                        out_file = self.carved_dir / filename
                        with open(out_file, "wb") as carved_file:
                            carved_file.write(body)

                        self.carved_files.append({
                            "filename": filename,
                            "saved_path": str(out_file),
                            "size_bytes": len(body)
                        })
                        self.file_counter += 1

    def get_result(self):
        status = "SUCCESS" if self.carved_files else "SKIPPED"
        return self.build_result(
            artifact="File_Carver",
            status=status,
            count=len(self.carved_files),
            message=f"Carved {len(self.carved_files)} files from PCAP.",
            data=self.carved_files
        )

    def extract(self):
        if not SCAPY_AVAILABLE:
            return self.build_result(
                artifact="File_Carver",
                status="FAILED",
                message="Scapy is not installed."
            )

        try:
            for pkt in self.context.iter_packets():
                self.process_packet(pkt)
            return self.get_result()
        except Exception as e:
            return self.build_result(
                artifact="File_Carver",
                status="FAILED",
                message=f"Error reading PCAP: {e}"
            )
