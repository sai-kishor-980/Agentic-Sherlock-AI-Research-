"""Generate self-contained validation datasets under datasets/ with isolated ground truth."""
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil

from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, Raw, TCP, UDP, wrpcap


ROOT = Path(__file__).resolve().parents[1]
EVIDENCES_DIR = ROOT.parent / "evidences"
DATASETS_DIR = ROOT / "datasets"


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def build_phishing_dataset() -> None:
    base = DATASETS_DIR / "phishing_sample"
    ev_dir = base / "evidence"
    gt_dir = base / "ground_truth"
    ev_dir.mkdir(parents=True, exist_ok=True)
    gt_dir.mkdir(parents=True, exist_ok=True)

    # 1. Phishing EML with spoofed auth failure, malicious OAuth lure link, and staged .vbs attachment
    eml = (
        "From: security-notice@micros0ft-verify.example\r\n"
        "To: alice.bennett@acme-finance.example\r\n"
        "Subject: Immediate MFA Re-verification Required\r\n"
        "Date: Tue, 10 Nov 2026 10:02:15 +0000\r\n"
        "Authentication-Results: mx.acme-finance.example; spf=fail smtp.mailfrom=micros0ft-verify.example; dkim=fail\r\n"
        "Received: from relay99.bulletproof.example (203.0.113.77) by mx.acme-finance.example; Tue, 10 Nov 2026 10:02:14 +0000\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/mixed; boundary=\"PHISHBND\"\r\n"
        "\r\n"
        "--PHISHBND\r\n"
        "Content-Type: text/html; charset=utf-8\r\n\r\n"
        "<html><body><p>Confirm your session at <a href=\"https://login.micros0ft-verify.example/oauth/token\">Verify Account</a>.</p></body></html>\r\n"
        "--PHISHBND\r\n"
        "Content-Type: application/octet-stream; name=\"mfa_sync_launcher.vbs\"\r\n"
        "Content-Disposition: attachment; filename=\"mfa_sync_launcher.vbs\"\r\n"
        "Content-Transfer-Encoding: base64\r\n\r\n"
        "V1NjcmlwdC5FY2hvICJwaGlzaF9zdGFnZSI=\r\n"
        "--PHISHBND--\r\n"
    )
    (ev_dir / "phishing_lure.eml").write_bytes(eml.encode("utf-8"))

    # 2. Binary PCAP showing DNS resolution + HTTP request to lookalike domain + unrelated DNS traffic
    t_dns = datetime(2026, 11, 10, 10, 3, 5, tzinfo=timezone.utc).timestamp()
    p1 = Ether() / IP(src="10.20.1.45", dst="10.20.0.2") / UDP(sport=51100, dport=53) / DNS(
        rd=1, qd=DNSQR(qname="login.micros0ft-verify.example")
    )
    p1.time = t_dns
    p2 = Ether() / IP(src="10.20.0.2", dst="10.20.1.45") / UDP(sport=53, dport=51100) / DNS(
        qr=1,
        qd=DNSQR(qname="login.micros0ft-verify.example"),
        an=DNSRR(rrname="login.micros0ft-verify.example", rdata="203.0.113.77"),
    )
    p2.time = t_dns + 0.04
    p3 = (
        Ether()
        / IP(src="10.20.1.45", dst="203.0.113.77")
        / TCP(sport=52400, dport=80, flags="PA")
        / Raw(load=b"GET /oauth/token?u=alice HTTP/1.1\r\nHost: login.micros0ft-verify.example\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
    )
    p3.time = t_dns + 1.2
    p_benign = Ether() / IP(src="10.20.1.45", dst="10.20.0.2") / UDP(sport=51199, dport=53) / DNS(
        rd=1, qd=DNSQR(qname="time.windows.com")
    )
    p_benign.time = t_dns + 4.0
    wrpcap(str(ev_dir / "capture_phishing.pcap"), [p1, p2, p3, p_benign])

    # 3. Copy real EVTX + LNK host artifacts if present
    for fname in ("Application.evtx", "Beth_Secret.lnk"):
        src = EVIDENCES_DIR / fname
        if src.exists():
            shutil.copy2(src, ev_dir / fname)

    _write_json(
        gt_dir / "expected.json",
        {
            "scenario": "phishing",
            "expected_indicators": [
                "security-notice@micros0ft-verify.example",
                "login.micros0ft-verify.example",
                "203.0.113.77",
                "mfa_sync_launcher.vbs",
            ],
            "expected_correlation_types": ["EMAIL_URL_TO_NETWORK"],
            "expected_contradictions": ["EMAIL_AUTHENTICATION_FAILURE"],
            "in_scope_domains": ["email", "network", "logs", "disk"],
            "out_of_scope_agents": ["memory_agent", "registry_agent"],
        },
    )


def build_ransomware_dataset() -> None:
    base = DATASETS_DIR / "ransomware_sample"
    ev_dir = base / "evidence"
    gt_dir = base / "ground_truth"
    ev_dir.mkdir(parents=True, exist_ok=True)
    gt_dir.mkdir(parents=True, exist_ok=True)

    p1 = Ether() / IP(src="10.20.2.88", dst="10.20.0.2") / UDP(sport=53210, dport=53) / DNS(
        rd=1, qd=DNSQR(qname="c2-keydrop.darknet.example")
    )
    p2 = (
        Ether()
        / IP(src="10.20.2.88", dst="198.51.100.99")
        / TCP(sport=53215, dport=80, flags="PA")
        / Raw(load=b"POST /register-key HTTP/1.1\r\nHost: c2-keydrop.darknet.example\r\nContent-Length: 4\r\n\r\nPING")
    )
    wrpcap(str(ev_dir / "ransomware_c2.pcap"), [p1, p2])

    for fname in ("SYSTEM", "VMWARETRAY.EXE-029F476F.pf"):
        src = EVIDENCES_DIR / fname
        if src.exists():
            shutil.copy2(src, ev_dir / fname)

    _write_json(
        gt_dir / "expected.json",
        {
            "scenario": "ransomware",
            "expected_indicators": ["c2-keydrop.darknet.example", "198.51.100.99"],
            "in_scope_domains": ["network", "registry"],
            "out_of_scope_agents": ["memory_agent", "logs_agent"],
        },
    )


def build_unauthorized_access_dataset() -> None:
    base = DATASETS_DIR / "unauthorized_access_sample"
    ev_dir = base / "evidence"
    gt_dir = base / "ground_truth"
    ev_dir.mkdir(parents=True, exist_ok=True)
    gt_dir.mkdir(parents=True, exist_ok=True)

    p1 = Ether() / IP(src="198.51.100.200", dst="10.20.5.10") / TCP(sport=44112, dport=3389, flags="S")
    p2 = Ether() / IP(src="10.20.5.10", dst="10.20.0.2") / UDP(sport=54200, dport=53) / DNS(
        rd=1, qd=DNSQR(qname="jump-exfil.partner-external.example")
    )
    wrpcap(str(ev_dir / "rdp_pivot.pcap"), [p1, p2])

    for fname in ("Application.evtx", "SAM"):
        src = EVIDENCES_DIR / fname
        if src.exists():
            shutil.copy2(src, ev_dir / fname)

    _write_json(
        gt_dir / "expected.json",
        {
            "scenario": "unauthorized_access",
            "expected_indicators": ["jump-exfil.partner-external.example", "198.51.100.200"],
            "in_scope_domains": ["network", "logs", "registry"],
            "out_of_scope_agents": ["memory_agent"],
        },
    )


def main() -> None:
    build_phishing_dataset()
    build_ransomware_dataset()
    build_unauthorized_access_dataset()
    print("Built phishing_sample, ransomware_sample, and unauthorized_access_sample datasets with isolated ground truth.")


if __name__ == "__main__":
    main()
