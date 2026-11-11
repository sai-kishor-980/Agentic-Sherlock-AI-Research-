import email
import hashlib
import mailbox
import re
from email.header import decode_header
from pathlib import Path
from typing import Any
from bs4 import BeautifulSoup

try:
    import extract_msg
    HAS_EXTRACT_MSG = True
except ImportError:
    HAS_EXTRACT_MSG = False


URL_REGEX = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)


def _decode_header_val(val: str | None) -> str:
    if not val:
        return ""
    parts = []
    for text, enc in decode_header(val):
        if isinstance(text, bytes):
            try:
                parts.append(text.decode(enc or "utf-8", errors="ignore"))
            except Exception:
                parts.append(text.decode("latin1", errors="ignore"))
        else:
            parts.append(str(text))
    return "".join(parts)


def _extract_urls(text_body: str, html_body: str) -> list[str]:
    urls: list[str] = []
    seen: set[str] = set()
    for candidate in URL_REGEX.findall(text_body or ""):
        clean = candidate.rstrip(".,;:")
        if clean not in seen:
            seen.add(clean)
            urls.append(clean)
    if html_body:
        soup = BeautifulSoup(html_body, "lxml")
        for tag in soup.find_all("a", href=True):
            href = str(tag["href"]).strip()
            if href.lower().startswith(("http://", "https://")) and href not in seen:
                seen.add(href)
                urls.append(href)
        for candidate in URL_REGEX.findall(soup.get_text(" ")):
            clean = candidate.rstrip(".,;:")
            if clean not in seen:
                seen.add(clean)
                urls.append(clean)
    return urls


def _enrich_mime_message(msg: email.message.Message, source_file: str, locator_prefix: str) -> dict[str, Any]:
    received_headers = [_decode_header_val(h) for h in msg.get_all("Received", [])]
    auth_results = [_decode_header_val(h) for h in msg.get_all("Authentication-Results", [])]
    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict[str, Any]] = []

    if msg.is_multipart():
        for idx, part in enumerate(msg.walk()):
            ctype = part.get_content_type()
            disp = str(part.get("Content-Disposition", ""))
            fname = part.get_filename()
            payload = part.get_payload(decode=True)
            if "attachment" in disp.lower() or fname:
                data = payload or b""
                attachments.append(
                    {
                        "filename": _decode_header_val(fname or f"part_{idx}.bin"),
                        "content_type": ctype,
                        "size_bytes": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(),
                    }
                )
            elif ctype == "text/plain" and payload:
                plain_parts.append(payload.decode(part.get_content_charset() or "utf-8", errors="ignore"))
            elif ctype == "text/html" and payload:
                html_parts.append(payload.decode(part.get_content_charset() or "utf-8", errors="ignore"))
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            text = payload.decode(msg.get_content_charset() or "utf-8", errors="ignore")
            if msg.get_content_type() == "text/html":
                html_parts.append(text)
            else:
                plain_parts.append(text)

    text_body = "\n".join(plain_parts).strip()
    html_body = "\n".join(html_parts).strip()
    if not text_body and html_body:
        text_body = BeautifulSoup(html_body, "lxml").get_text(" ", strip=True)

    return {
        "source_file": source_file,
        "locator": locator_prefix,
        "message_id": _decode_header_val(msg.get("Message-ID")),
        "from": _decode_header_val(msg.get("From")),
        "reply_to": _decode_header_val(msg.get("Reply-To")),
        "return_path": _decode_header_val(msg.get("Return-Path")),
        "to": _decode_header_val(msg.get("To")),
        "cc": _decode_header_val(msg.get("Cc")),
        "subject": _decode_header_val(msg.get("Subject")),
        "date": _decode_header_val(msg.get("Date")),
        "x_originating_ip": _decode_header_val(msg.get("X-Originating-IP")),
        "received_chain": received_headers,
        "authentication_results": auth_results,
        "urls": _extract_urls(text_body, html_body),
        "body_text": text_body[:8000],
        "attachments": attachments,
    }


def enrich_email_directory(input_dir: Path) -> list[dict[str, Any]]:
    """
    Supplement prot1-main EmailAnalyzer with phishing-critical forensic metadata:
    Received chains, SPF/DKIM/DMARC headers, Reply-To/Return-Path mismatches,
    full URL extraction from text/HTML, and attachment SHA-256 digests.
    """
    enriched: list[dict[str, Any]] = []
    for path in sorted(input_dir.rglob("*")):
        if not path.is_file():
            continue
        suffix = path.suffix.lower()
        if suffix == ".eml":
            with open(path, "rb") as f:
                msg = email.message_from_binary_file(f)
            enriched.append(_enrich_mime_message(msg, path.name, f"eml:{path.name}"))
        elif suffix == ".mbox":
            mbox = mailbox.mbox(str(path))
            try:
                for idx, msg in enumerate(mbox):
                    enriched.append(_enrich_mime_message(msg, path.name, f"mbox:{path.name}#idx={idx}"))
            finally:
                mbox.close()
        elif suffix == ".msg" and HAS_EXTRACT_MSG:
            msg_obj = extract_msg.Message(str(path))
            try:
                msg_obj.parse()
                body_txt = str(msg_obj.body or "")
                html_raw = getattr(msg_obj, "htmlBody", b"") or b""
                html_txt = html_raw.decode("utf-8", errors="ignore") if isinstance(html_raw, bytes) else str(html_raw)
                atts = []
                for att in msg_obj.attachments:
                    data = getattr(att, "data", None) or b""
                    if isinstance(data, str):
                        data = data.encode("utf-8", errors="ignore")
                    atts.append(
                        {
                            "filename": str(getattr(att, "longFilename", None) or getattr(att, "shortFilename", None) or "unnamed"),
                            "content_type": "application/octet-stream",
                            "size_bytes": len(data),
                            "sha256": hashlib.sha256(data).hexdigest(),
                        }
                    )
                enriched.append(
                    {
                        "source_file": path.name,
                        "locator": f"msg:{path.name}",
                        "message_id": str(msg_obj.message_id or ""),
                        "from": str(msg_obj.sender or ""),
                        "reply_to": "",
                        "return_path": "",
                        "to": str(msg_obj.to or ""),
                        "cc": str(getattr(msg_obj, "cc", "") or ""),
                        "subject": str(msg_obj.subject or ""),
                        "date": str(msg_obj.date or ""),
                        "x_originating_ip": "",
                        "received_chain": [],
                        "authentication_results": [],
                        "urls": _extract_urls(body_txt, html_txt),
                        "body_text": body_txt[:8000],
                        "attachments": atts,
                    }
                )
            finally:
                msg_obj.close()
    return enriched

