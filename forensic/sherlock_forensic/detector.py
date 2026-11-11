from pathlib import Path
from typing import Optional


class EvidenceDetector:
    """
    Forensic evidence format detector adapted from prot1-main EvidenceDetector,
    extended to normalize standalone Windows Registry hives and email formats.
    """

    EXTENSION_MAP = {
        ".e01": "disk",
        ".ex01": "disk",
        ".raw": "disk",
        ".img": "disk",
        ".dd": "disk",
        ".001": "disk",
        ".bin": "disk",
        ".mem": "memory",
        ".dmp": "memory",
        ".vmem": "memory",
        ".pcap": "pcap",
        ".pcapng": "pcap",
        ".evtx": "eventlog",
        ".lnk": "lnk",
        ".pf": "prefetch",
        ".eml": "email",
        ".msg": "email",
        ".mbox": "email",
        ".automaticdestinations-ms": "jumplist",
        ".customdestinations-ms": "jumplist",
        ".mft": "mft",
    }

    REGISTRY_FILENAMES = {
        "sam",
        "system",
        "software",
        "security",
        "default",
        "ntuser.dat",
        "usrclass.dat",
        "amcache.hve",
    }

    @classmethod
    def detect(cls, path_or_name: str | Path, declared_type: Optional[str] = None) -> str:
        path = Path(path_or_name)
        name_lower = path.name.lower()

        if name_lower == "$mft":
            return "mft"
        if name_lower.startswith("$i") or name_lower.startswith("$r") or name_lower == "$recycle.bin":
            return "recyclebin"
        if name_lower in cls.REGISTRY_FILENAMES or name_lower.endswith("_ntuser.dat"):
            return "registry"

        suffix = path.suffix.lower()
        if suffix == ".reg":
            return "registry"
        if suffix == ".raw" and any(k in name_lower for k in ("mem", "ram", "dmp", "vol", "vmem")):
            return "memory"
        if suffix in cls.EXTENSION_MAP:
            return cls.EXTENSION_MAP[suffix]
        if declared_type:
            return declared_type.lower()
        return "unknown"

