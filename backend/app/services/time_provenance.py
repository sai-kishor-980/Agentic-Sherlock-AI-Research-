"""Timestamp provenance, timezone ambiguity, DST fold, clock drift, precision, and filesystem semantics analysis.

Standards referenced cleanly:
- ISO 8601 / RFC 3339 for explicit UTC (`Z`) and numeric offset (`+HH:MM` / `-HH:MM`) serialization.
- NTFS (`$STANDARD_INFORMATION` / `$FILE_NAME` 100ns UTC ticks) vs FAT32/exFAT (2-second local mtime / 1-day atime) semantics.
Never treats ambiguous local timestamps, DST fold boundaries, or uncalibrated clock drift as verified UTC.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Optional

_EXPLICIT_TZ_RE = re.compile(r"(?:Z|[+-]\d{2}:?\d{2}|\bUTC\b|\bGMT\b)$", re.IGNORECASE)
_SUBSEC_RE = re.compile(r"\.(\d{1,9})")

VALID_TZ_CONFIDENCE = ("EXACT_UTC", "OFFSET_KNOWN", "DST_AMBIGUOUS", "UNSPECIFIED")


def _parse_iso_dt(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        return value
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if cleaned.endswith(" UTC"):
        cleaned = cleaned[:-4].strip() + "+00:00"
    elif cleaned.endswith(" GMT"):
        cleaned = cleaned[:-4].strip() + "+00:00"
    elif cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(cleaned)
    except ValueError:
        return None


def _detect_precision(raw_str: str, filesystem_semantics: str) -> str:
    if filesystem_semantics == "FAT32_LOCAL_UNSPECIFIED":
        return "TWO_SECOND"
    m = _SUBSEC_RE.search(raw_str)
    if m:
        digits = len(m.group(1))
        if digits >= 7:
            return "NANOSECOND"
        if digits >= 4:
            return "MICROSECOND"
        return "MILLISECOND"
    if re.search(r"\d{2}:\d{2}:\d{2}", raw_str):
        return "SECOND"
    if re.search(r"\d{2}:\d{2}", raw_str):
        return "MINUTE"
    if re.search(r"\d{4}-\d{2}-\d{2}$", raw_str.strip()):
        return "DAY"
    return "UNKNOWN"


def _detect_filesystem_semantics(artifact_type: str, source_filename: str, payload: dict[str, Any]) -> str:
    fs_hint = str(payload.get("filesystem") or payload.get("fs_type") or "").upper()
    name_upper = source_filename.upper()
    if "FAT32" in fs_hint or "VFAT" in fs_hint or "FAT16" in fs_hint or "FAT32" in name_upper:
        return "FAT32_LOCAL_UNSPECIFIED"
    if "EXFAT" in fs_hint or "EXFAT" in name_upper:
        return "EXFAT_OFFSET_OPTIONAL"
    if "EXT4" in fs_hint or "EXT3" in fs_hint or "XFS" in fs_hint:
        return "POSIX_EXT_UTC_NS"
    if artifact_type.startswith("mft") or "NTFS" in fs_hint or "$MFT" in name_upper:
        return "NTFS_UTC_100NS"
    if artifact_type.startswith("evtx") or artifact_type.startswith("prefetch") or artifact_type.startswith("lnk") or artifact_type.startswith("registry"):
        return "WINDOWS_FILETIME_UTC"
    if artifact_type.startswith("pcap"):
        return "PCAP_EPOCH_UTC"
    if artifact_type.startswith("email"):
        return "RFC5322_DATE_HEADER"
    return "GENERIC_RECORD_TIMESTAMP"


def assess_timestamp_provenance(
    *,
    raw_timestamp: Any,
    existing_event_dt: Optional[datetime],
    artifact_domain: str,
    artifact_type: str,
    source_filename: str,
    payload: dict[str, Any],
) -> tuple[Optional[datetime], dict[str, Any], list[str]]:
    """Evaluate raw timestamp provenance and enforce non-fabrication of UTC when timezone/drift is ambiguous.

    Returns (verified_utc_dt_or_None, provenance_dict, additional_limitations).
    """
    limitations: list[str] = []
    fs_semantics = _detect_filesystem_semantics(artifact_type, source_filename, payload)

    raw_candidate = (
        raw_timestamp
        if raw_timestamp is not None
        else payload.get("raw_timestamp")
        or payload.get("timestamp_raw")
        or payload.get("event_timestamp_raw")
        or payload.get("timestamp")
        or payload.get("date")
    )
    if raw_candidate is None and existing_event_dt is not None:
        raw_candidate = existing_event_dt.isoformat()

    raw_str = str(raw_candidate).strip() if raw_candidate is not None else ""
    source_tz_name = str(payload.get("source_timezone") or payload.get("timezone") or "").strip() or None
    clock_drift_seconds = payload.get("clock_drift_seconds")
    drift_uncalibrated = bool(payload.get("clock_drift_uncalibrated", False))
    dst_ambiguous_flag = bool(payload.get("dst_ambiguous") or payload.get("is_dst_fold") or payload.get("fold") in (0, 1))

    # Detect NTFS $STANDARD_INFORMATION vs $FILE_NAME timestomp discrepancy when both exist
    si_ts = _parse_iso_dt(payload.get("si_created") or payload.get("standard_information_created"))
    fn_ts = _parse_iso_dt(payload.get("fn_created") or payload.get("file_name_created"))
    is_timestomp_suspect = bool(payload.get("is_timestomp_suspect", False))
    if si_ts is not None and fn_ts is not None:
        # Compare in naive/UTC consistently if offsets present or both naive
        try:
            si_cmp = si_ts.astimezone(timezone.utc) if si_ts.tzinfo else si_ts
            fn_cmp = fn_ts.astimezone(timezone.utc) if fn_ts.tzinfo else fn_ts
            if si_cmp.tzinfo and not fn_cmp.tzinfo:
                fn_cmp = fn_cmp.replace(tzinfo=timezone.utc)
            elif fn_cmp.tzinfo and not si_cmp.tzinfo:
                si_cmp = si_cmp.replace(tzinfo=timezone.utc)
            if abs((fn_cmp - si_cmp).total_seconds()) > 5.0 and si_cmp < fn_cmp:
                is_timestomp_suspect = True
                limitations.append(
                    f"Potential timestomping indicator: NTFS $STANDARD_INFORMATION ({si_ts.isoformat()}) precedes $FILE_NAME ({fn_ts.isoformat()})."
                )
        except Exception:
            pass

    if not raw_str:
        prov = {
            "raw_timestamp": None,
            "verified_utc": None,
            "timezone_confidence": "UNSPECIFIED",
            "source_timezone": source_tz_name,
            "precision": "UNKNOWN",
            "filesystem_semantics": fs_semantics,
            "clock_drift_seconds": clock_drift_seconds,
            "clock_drift_uncalibrated": drift_uncalibrated,
            "is_timestomp_suspect": is_timestomp_suspect,
            "ambiguity_reason": "No timestamp value present in artifact payload.",
        }
        return None, prov, limitations

    precision = _detect_precision(raw_str, fs_semantics)
    parsed_dt = _parse_iso_dt(raw_str) or existing_event_dt

    ambiguity_reason: Optional[str] = None
    tz_confidence = "UNSPECIFIED"

    # Determine explicit UTC / offset vs ambiguity
    has_explicit_tz = bool(_EXPLICIT_TZ_RE.search(raw_str))
    if isinstance(raw_candidate, datetime) and raw_candidate.tzinfo is not None:
        has_explicit_tz = True

    if fs_semantics == "FAT32_LOCAL_UNSPECIFIED" and not has_explicit_tz:
        tz_confidence = "UNSPECIFIED"
        ambiguity_reason = "FAT32 directory timestamps store local wall-clock time at 2-second granularity without timezone offset."
    elif dst_ambiguous_flag and not has_explicit_tz:
        tz_confidence = "DST_AMBIGUOUS"
        ambiguity_reason = f"Timestamp falls across a Daylight Saving Time (DST) transition boundary ({source_tz_name or 'local timezone'}) with ambiguous UTC mapping."
    elif parsed_dt is not None and (parsed_dt.tzinfo is not None and has_explicit_tz):
        if raw_str.endswith("Z") or raw_str.endswith("+00:00") or raw_str.upper().endswith("UTC") or raw_str.upper().endswith("GMT"):
            tz_confidence = "EXACT_UTC"
        else:
            tz_confidence = "OFFSET_KNOWN"
    elif existing_event_dt is not None and has_explicit_tz:
        tz_confidence = "EXACT_UTC"
    else:
        tz_confidence = "UNSPECIFIED"
        ambiguity_reason = (
            f"Naive timestamp '{raw_str}' lacks explicit UTC/offset designation"
            + (f" (source_timezone={source_tz_name})" if source_tz_name else "")
            + "; not silently converted to UTC."
        )

    if drift_uncalibrated:
        limitations.append(
            f"Source clock drift is uncalibrated for {source_filename}; raw timestamp '{raw_str}' requires manual NTP/DC offset validation."
        )
        # If drift is explicitly uncalibrated without offset, refuse false UTC certainty
        if tz_confidence in ("EXACT_UTC", "OFFSET_KNOWN") and clock_drift_seconds is None:
            tz_confidence = "UNSPECIFIED"
            ambiguity_reason = "Uncalibrated host clock drift flagged; UTC timeline placement withheld."

    verified_utc: Optional[datetime] = None
    if tz_confidence in ("EXACT_UTC", "OFFSET_KNOWN") and parsed_dt is not None:
        dt_utc = parsed_dt.astimezone(timezone.utc) if parsed_dt.tzinfo else parsed_dt.replace(tzinfo=timezone.utc)
        if isinstance(clock_drift_seconds, (int, float)) and not drift_uncalibrated and clock_drift_seconds != 0:
            from datetime import timedelta

            dt_utc = dt_utc + timedelta(seconds=float(clock_drift_seconds))
        verified_utc = dt_utc

    if tz_confidence in ("UNSPECIFIED", "DST_AMBIGUOUS") and ambiguity_reason:
        limitations.append(ambiguity_reason)

    prov = {
        "raw_timestamp": raw_str,
        "verified_utc": verified_utc.isoformat() if verified_utc is not None else None,
        "timezone_confidence": tz_confidence,
        "source_timezone": source_tz_name,
        "precision": precision,
        "filesystem_semantics": fs_semantics,
        "clock_drift_seconds": clock_drift_seconds,
        "clock_drift_uncalibrated": drift_uncalibrated,
        "is_timestomp_suspect": is_timestomp_suspect,
        "ambiguity_reason": ambiguity_reason,
    }
    return verified_utc, prov, limitations

