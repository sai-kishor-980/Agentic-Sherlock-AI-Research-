import hashlib
import shutil
from pathlib import Path

import pytest

from sherlock_forensic.detector import EvidenceDetector
from sherlock_forensic.pipeline import ForensicExtractionPipeline


PROJECT_ROOT = Path(__file__).resolve().parents[3]
EVIDENCES_DIR = PROJECT_ROOT / "evidences"
CFREDS_E01 = PROJECT_ROOT / "prot1-main" / "CFReDS001.E01"


def _stage_working_copy(src: Path, dest_dir: Path) -> tuple[Path, str]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / src.name
    shutil.copy2(src, dest)
    sha = hashlib.sha256(dest.read_bytes()).hexdigest()
    return dest, sha


def _assert_common_provenance(report, expected_domain: str | None = None):
    assert report.evidence_id
    assert report.source_filename
    assert len(report.source_hash) == 64
    for art in report.artifacts:
        assert art.evidence_id == report.evidence_id
        assert art.source_filename == report.source_filename
        assert art.source_hash == report.source_hash
        assert art.source_locator
        assert art.extraction_tool
        assert art.extractor_version
        assert art.extraction_timestamp is not None
        assert art.summary
        if expected_domain:
            assert art.artifact_domain == expected_domain


def test_pcap_extraction_real_sample(tmp_path: Path):
    src = EVIDENCES_DIR / "sample.pcap"
    if not src.exists():
        pytest.skip("sample.pcap not present")
    wc, sha = _stage_working_copy(src, tmp_path / "wc")
    report = ForensicExtractionPipeline().extract(
        evidence_id="ev-pcap-1",
        working_copy_path=wc,
        source_filename=src.name,
        source_hash=sha,
        output_root=tmp_path / "out_pcap",
    )
    assert report.evidence_type == "pcap"
    assert report.status in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS")
    assert len(report.artifacts) > 0
    _assert_common_provenance(report, "network")


def test_evtx_extraction_real_sample(tmp_path: Path):
    src = EVIDENCES_DIR / "Application.evtx"
    if not src.exists():
        pytest.skip("Application.evtx not present")
    wc, sha = _stage_working_copy(src, tmp_path / "wc")
    report = ForensicExtractionPipeline().extract(
        evidence_id="ev-evtx-1",
        working_copy_path=wc,
        source_filename=src.name,
        source_hash=sha,
        output_root=tmp_path / "out_evtx",
    )
    assert report.evidence_type == "eventlog"
    assert report.status in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS")
    assert len(report.artifacts) > 0
    _assert_common_provenance(report, "logs")


def test_lnk_extraction_real_sample(tmp_path: Path):
    src = EVIDENCES_DIR / "Beth_Secret.lnk"
    if not src.exists():
        pytest.skip("Beth_Secret.lnk not present")
    wc, sha = _stage_working_copy(src, tmp_path / "wc")
    report = ForensicExtractionPipeline().extract(
        evidence_id="ev-lnk-1",
        working_copy_path=wc,
        source_filename=src.name,
        source_hash=sha,
        output_root=tmp_path / "out_lnk",
    )
    assert report.evidence_type == "lnk"
    assert report.status in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS")
    assert len(report.artifacts) > 0
    _assert_common_provenance(report, "disk")


def test_prefetch_extraction_real_sample(tmp_path: Path):
    src = EVIDENCES_DIR / "VMWARETRAY.EXE-029F476F.pf"
    if not src.exists():
        pytest.skip("VMWARETRAY pf not present")
    wc, sha = _stage_working_copy(src, tmp_path / "wc")
    report = ForensicExtractionPipeline().extract(
        evidence_id="ev-pf-1",
        working_copy_path=wc,
        source_filename=src.name,
        source_hash=sha,
        output_root=tmp_path / "out_pf",
    )
    assert report.evidence_type == "prefetch"
    # pyprefetch may not be installed in all Python envs; verify honest status or extracted artifacts
    if report.status in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS"):
        _assert_common_provenance(report, "disk")
    else:
        assert report.status in ("INSUFFICIENT_EVIDENCE", "FAILED")
        assert report.limitations or report.errors


def test_registry_hive_extraction_real_samples(tmp_path: Path):
    system_src = EVIDENCES_DIR / "SYSTEM"
    sam_src = EVIDENCES_DIR / "SAM"
    if not system_src.exists() or not sam_src.exists():
        pytest.skip("Registry hive samples not present")
    wc_sys, sha_sys = _stage_working_copy(system_src, tmp_path / "wc_sys")
    report_sys = ForensicExtractionPipeline().extract(
        evidence_id="ev-reg-sys",
        working_copy_path=wc_sys,
        source_filename=system_src.name,
        source_hash=sha_sys,
        output_root=tmp_path / "out_sys",
    )
    assert report_sys.evidence_type == "registry"
    assert report_sys.status in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS")
    assert len(report_sys.artifacts) > 0
    _assert_common_provenance(report_sys, "registry")

    wc_sam, sha_sam = _stage_working_copy(sam_src, tmp_path / "wc_sam")
    report_sam = ForensicExtractionPipeline().extract(
        evidence_id="ev-reg-sam",
        working_copy_path=wc_sam,
        source_filename=sam_src.name,
        source_hash=sha_sam,
        output_root=tmp_path / "out_sam",
    )
    assert report_sam.evidence_type == "registry"
    assert report_sam.status in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS", "INSUFFICIENT_EVIDENCE")


def test_disk_image_e01_extraction_real_sample(tmp_path: Path):
    if not CFREDS_E01.exists():
        pytest.skip("CFReDS001.E01 not present")
    wc, sha = _stage_working_copy(CFREDS_E01, tmp_path / "wc_e01")
    report = ForensicExtractionPipeline().extract(
        evidence_id="ev-e01-1",
        working_copy_path=wc,
        source_filename=CFREDS_E01.name,
        source_hash=sha,
        output_root=tmp_path / "out_e01",
    )
    assert report.evidence_type == "disk"
    assert report.status in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS")
    assert len(report.artifacts) > 0
    _assert_common_provenance(report)


def test_eml_phishing_extraction_and_enrichment(tmp_path: Path):
    eml_path = tmp_path / "wc_eml" / "urgent_invoice.eml"
    eml_path.parent.mkdir(parents=True, exist_ok=True)
    raw_eml = (
        "From: billing@paypa1-support.example\r\n"
        "To: alice@acme-corp.example\r\n"
        "Subject: Urgent Invoice Action Required\r\n"
        "Date: Tue, 10 Nov 2026 09:15:00 +0000\r\n"
        "Authentication-Results: mx.acme-corp.example; spf=fail smtp.mailfrom=paypa1-support.example; dkim=fail\r\n"
        "Received: from mail.evil-relay.example (198.51.100.44) by mx.acme-corp.example; Tue, 10 Nov 2026 09:15:00 +0000\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/mixed; boundary=\"BOUND123\"\r\n"
        "\r\n"
        "--BOUND123\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "\r\n"
        "<html><body><p>Review your invoice at <a href=\"https://portal.paypa1-support.example/login\">here</a>.</p></body></html>\r\n"
        "--BOUND123\r\n"
        "Content-Type: application/octet-stream; name=\"invoice_2026.vbs\"\r\n"
        "Content-Disposition: attachment; filename=\"invoice_2026.vbs\"\r\n"
        "Content-Transfer-Encoding: base64\r\n"
        "\r\n"
        "V1NjcmlwdC5FY2hvICJ0ZXN0Ig==\r\n"
        "--BOUND123--\r\n"
    )
    eml_path.write_text(raw_eml, encoding="utf-8")
    sha = hashlib.sha256(eml_path.read_bytes()).hexdigest()

    report = ForensicExtractionPipeline().extract(
        evidence_id="ev-eml-1",
        working_copy_path=eml_path,
        source_filename=eml_path.name,
        source_hash=sha,
        output_root=tmp_path / "out_eml",
    )
    assert report.evidence_type == "email"
    assert report.status in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS")
    assert len(report.artifacts) >= 1
    _assert_common_provenance(report, "email")
    joined_json = str([a.payload for a in report.artifacts])
    assert "portal.paypa1-support.example" in joined_json
    assert "invoice_2026.vbs" in joined_json


def test_unknown_and_missing_evidence_honest_failure(tmp_path: Path):
    unknown_file = tmp_path / "random.xyz"
    unknown_file.write_bytes(b"UNKNOWNBINARYDATA")
    sha = hashlib.sha256(unknown_file.read_bytes()).hexdigest()
    assert EvidenceDetector.detect(unknown_file) == "unknown"

    report_unk = ForensicExtractionPipeline().extract(
        evidence_id="ev-unk",
        working_copy_path=unknown_file,
        source_filename=unknown_file.name,
        source_hash=sha,
        output_root=tmp_path / "out_unk",
    )
    assert report_unk.status in ("NOT_IN_SCOPE", "FAILED")

    report_missing = ForensicExtractionPipeline().extract(
        evidence_id="ev-missing",
        working_copy_path=tmp_path / "does_not_exist.pcap",
        source_filename="does_not_exist.pcap",
        source_hash="0" * 64,
        output_root=tmp_path / "out_missing",
    )
    assert report_missing.status == "FAILED"


def test_disk_extraction_empty_raw_image(tmp_path: Path):
    empty_file = tmp_path / "empty_disk.bin"
    empty_file.write_bytes(b"")
    sha = hashlib.sha256(b"").hexdigest()

    report = ForensicExtractionPipeline().extract(
        evidence_id="ev-empty-disk",
        working_copy_path=empty_file,
        source_filename=empty_file.name,
        source_hash=sha,
        output_root=tmp_path / "out_empty_disk",
    )
    assert report.evidence_type == "disk"
    assert report.status == "FAILED"
    assert len(report.artifacts) == 0
    assert len(report.errors) >= 1
    assert any("empty" in e.lower() for e in report.errors)


def test_disk_extraction_corrupted_raw_binary(tmp_path: Path):
    corrupt_file = tmp_path / "corrupt_disk.raw"
    corrupt_file.write_bytes(b"GARBAGE_RANDOM_CORRUPT_BYTES_NOT_A_FILESYSTEM" * 20)
    sha = hashlib.sha256(corrupt_file.read_bytes()).hexdigest()

    report = ForensicExtractionPipeline().extract(
        evidence_id="ev-corrupt-disk",
        working_copy_path=corrupt_file,
        source_filename=corrupt_file.name,
        source_hash=sha,
        output_root=tmp_path / "out_corrupt_disk",
    )
    assert report.evidence_type == "disk"
    assert report.status == "FAILED"
    assert len(report.artifacts) == 0
    assert len(report.errors) >= 1


def test_disk_extraction_invalid_partition_table(tmp_path: Path):
    fake_mbr = tmp_path / "invalid_mbr.dd"
    fake_mbr.write_bytes(b"\x00" * 510 + b"\x55\xaa")
    sha = hashlib.sha256(fake_mbr.read_bytes()).hexdigest()

    report = ForensicExtractionPipeline().extract(
        evidence_id="ev-invalid-mbr",
        working_copy_path=fake_mbr,
        source_filename=fake_mbr.name,
        source_hash=sha,
        output_root=tmp_path / "out_invalid_mbr",
    )
    assert report.evidence_type == "disk"
    assert report.status == "FAILED"
    assert len(report.artifacts) == 0
    assert len(report.errors) >= 1
    assert any("partition" in e.lower() for e in report.errors)

