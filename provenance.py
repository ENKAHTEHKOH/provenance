import argparse
import hashlib
import json
import math
import mmap
import os
import re
import struct
import zlib
from collections import Counter
from dataclasses import asdict, dataclass, field
from typing import List, Optional


@dataclass
class ForensicFinding:
    severity: str       # "INFO" | "WARN" | "ANOMALY"
    category: str       # e.g., "SIGNATURE", "REVISION_HISTORY", "ENTROPY", "CHUNK_INTEGRITY"
    message: str
    offset: Optional[int] = None


@dataclass
class ForensicReport:
    filename: str
    size_bytes: int
    sha256: str
    declared_extension: str
    detected_format: str
    shannon_entropy: float
    trailing_bytes_after_eof: int
    findings: List[ForensicFinding] = field(default_factory=list)
    extracted_metadata: dict = field(default_factory=dict)


# 1. Information Theory: Shannon Entropy Calculator
def calculate_shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(entropy, 4)


# 2. Magic Byte Signature Detection
MAGIC_SIGNATURES = [
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"%PDF-", "PDF"),
    (b"PK\x03\x04", "ZIP/DOCX"),
    (b"\x7fELF", "ELF_BINARY"),
    (b"\xd4\xc3\xb2\xa1", "PCAP_LE"),
    (b"\xa1\xb2\xc3\xd4", "PCAP_BE"),
]


def detect_magic_format(mm: mmap.mmap) -> str:
    header = mm[:16]
    for sig, fmt in MAGIC_SIGNATURES:
        if header.startswith(sig):
            return fmt
    return "UNKNOWN"


# 3. PNG Binary Chunk Parser (Big-Endian TLV + CRC32 Verification)
def analyze_png(mm: mmap.mmap, report: ForensicReport) -> None:
    pos = 8  # Skip 8-byte PNG magic signature
    size = len(mm)
    iend_end = None
    text_chunks = {}

    while pos + 12 <= size:
        # Unpack 4-byte Big-Endian unsigned int (>I) + 4-byte chunk type (4s)
        length, chunk_type = struct.unpack(">I4s", mm[pos : pos + 8])
        chunk_data_start = pos + 8
        chunk_data_end = chunk_data_start + length
        crc_end = chunk_data_end + 4

        if crc_end > size:
            report.findings.append(
                ForensicFinding(
                    severity="ANOMALY",
                    category="TRUNCATED_CHUNK",
                    message=f"Chunk {chunk_type!r} declares length {length} exceeding file bounds.",
                    offset=pos,
                )
            )
            break

        chunk_data = mm[chunk_data_start:chunk_data_end]
        (expected_crc,) = struct.unpack(">I", mm[chunk_data_end:crc_end])
        actual_crc = zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF

        if expected_crc != actual_crc:
            report.findings.append(
                ForensicFinding(
                    severity="ANOMALY",
                    category="CRC_MISMATCH",
                    message=f"Chunk {chunk_type.decode('ascii', 'replace')} failed CRC32 integrity check (tampered payload).",
                    offset=pos,
                )
            )

        # Extract embedded tEXt / iTXt software/author metadata
        if chunk_type in (b"tEXt", b"iTXt"):
            parts = chunk_data.split(b"\x00", 1)
            if len(parts) == 2:
                key = parts[0].decode("latin-1", "replace")
                val = parts[1].decode("utf-8", "replace").strip("\x00")
                text_chunks[key] = val[:160]

        pos = crc_end
        if chunk_type == b"IEND":
            iend_end = pos
            break

    if text_chunks:
        report.extracted_metadata["png_text_chunks"] = text_chunks
        report.findings.append(
            ForensicFinding(
                severity="INFO",
                category="EMBEDDED_METADATA",
                message=f"Extracted {len(text_chunks)} text metadata keys from PNG chunks.",
            )
        )

    if iend_end is not None and iend_end < size:
        trailing = size - iend_end
        report.trailing_bytes_after_eof = trailing
        trailing_entropy = calculate_shannon_entropy(mm[iend_end:])
        report.findings.append(
            ForensicFinding(
                severity="ANOMALY",
                category="TRAILING_PAYLOAD",
                message=f"Detected {trailing} hidden bytes appended after PNG IEND marker (entropy={trailing_entropy} bits/byte).",
                offset=iend_end,
            )
        )


# 4. PDF Structural Revision & Ghost-Author Inspector
def analyze_pdf(mm: mmap.mmap, report: ForensicReport) -> None:
    raw_bytes = mm[:]
    eof_matches = [m.start() for m in re.finditer(rb"%%EOF", raw_bytes)]
    xref_matches = [m.start() for m in re.finditer(rb"startxref", raw_bytes)]

    report.extracted_metadata["eof_marker_count"] = len(eof_matches)
    report.extracted_metadata["xref_table_count"] = len(xref_matches)

    if len(eof_matches) > 1:
        report.findings.append(
            ForensicFinding(
                severity="WARN",
                category="INCREMENTAL_REVISIONS",
                message=f"PDF contains {len(eof_matches)} %%EOF markers—indicating {len(eof_matches) - 1} incremental post-creation edits.",
                offset=eof_matches[-1],
            )
        )

    # Scan for /Author, /Creator, /Producer, /CreationDate, /ModDate
    meta_keys = [b"Author", b"Creator", b"Producer", b"CreationDate", b"ModDate"]
    found_tags = {}
    for key in meta_keys:
        pattern = rb"/" + key + rb"\s*\(([^)]{1,120})\)"
        matches = re.findall(pattern, raw_bytes)
        if matches:
            decoded = [m.decode("latin-1", "replace") for m in matches]
            found_tags[key.decode("ascii")] = decoded if len(decoded) > 1 else decoded[0]

    if found_tags:
        report.extracted_metadata["pdf_dictionary_tags"] = found_tags

    # Check if CreationDate != ModDate
    c_date = found_tags.get("CreationDate")
    m_date = found_tags.get("ModDate")
    if c_date and m_date and c_date != m_date:
        report.findings.append(
            ForensicFinding(
                severity="WARN",
                category="TIMESTAMP_DIVERGENCE",
                message=f"CreationDate ({c_date}) differs from ModDate ({m_date}).",
            )
        )

    if eof_matches:
        last_eof_end = eof_matches[-1] + 5
        # Allow standard trailing newline bytes (\r, \n)
        while last_eof_end < len(raw_bytes) and raw_bytes[last_eof_end : last_eof_end + 1] in (b"\r", b"\n"):
            last_eof_end += 1
        if last_eof_end < len(raw_bytes):
            trailing = len(raw_bytes) - last_eof_end
            report.trailing_bytes_after_eof = trailing
            report.findings.append(
                ForensicFinding(
                    severity="ANOMALY",
                    category="TRAILING_PAYLOAD",
                    message=f"Found {trailing} unreferenced bytes after final %%EOF marker.",
                    offset=last_eof_end,
                )
            )


# 5. JPEG Marker Segment Scanner (APP1 EXIF / COM Comments / EOI 0xFFD9)
def analyze_jpeg(mm: mmap.mmap, report: ForensicReport) -> None:
    pos = 2  # Skip SOI (0xFF 0xD8)
    size = len(mm)
    markers_seen = []

    while pos + 4 <= size:
        if mm[pos] != 0xFF:
            break
        marker = mm[pos + 1]
        pos += 2

        # Standalone markers without length field (RST0-7, SOI, EOI)
        if marker in (0xD8, 0xD9) or (0xD0 <= marker <= 0xD7):
            if marker == 0xD9:
                if pos < size:
                    trailing = size - pos
                    report.trailing_bytes_after_eof = trailing
                    report.findings.append(
                        ForensicFinding(
                            severity="ANOMALY",
                            category="TRAILING_PAYLOAD",
                            message=f"Detected {trailing} bytes appended past JPEG End-Of-Image (0xFFD9).",
                            offset=pos,
                        )
                    )
                break
            continue

        # SOS (Start of Scan) begins compressed entropy-coded image stream until 0xFFD9
        if marker == 0xDA:
            eoi_idx = mm.find(b"\xff\xd9", pos)
            if eoi_idx != -1 and eoi_idx + 2 < size:
                trailing = size - (eoi_idx + 2)
                report.trailing_bytes_after_eof = trailing
                report.findings.append(
                    ForensicFinding(
                        severity="ANOMALY",
                        category="TRAILING_PAYLOAD",
                        message=f"Detected {trailing} bytes appended past JPEG End-Of-Image (0xFFD9).",
                        offset=eoi_idx + 2,
                    )
                )
            break

        (seg_len,) = struct.unpack(">H", mm[pos : pos + 2])
        seg_data = mm[pos + 2 : pos + seg_len]

        if marker == 0xE1:
            markers_seen.append("APP1 (EXIF/XMP)")
            if seg_data.startswith(b"Exif\x00\x00"):
                report.extracted_metadata["exif_present"] = True
        elif marker == 0xFE:
            comment = seg_data.decode("utf-8", "replace").strip()
            markers_seen.append("COM (Comment)")
            report.extracted_metadata["jpeg_comment"] = comment[:160]

        pos += seg_len

    if markers_seen:
        report.extracted_metadata["jpeg_segments"] = markers_seen

# 5B. PCAP Network Capture Dissector (Global Header -> Ethernet -> IPv4 -> TCP/UDP)
def analyze_pcap(mm: mmap.mmap, report: ForensicReport, little_endian: bool) -> None:
    endian = "<" if little_endian else ">"
    size = len(mm)
    if size < 24:
        report.findings.append(ForensicFinding("ANOMALY", "TRUNCATED_PCAP", "File smaller than 24-byte PCAP global header.", 0))
        return

    _, v_maj, v_min, _, _, snaplen, linktype = struct.unpack(f"{endian}IHHiIII", mm[:24])
    pos = 24
    packet_count = 0
    protocols = Counter()
    src_ips = Counter()
    cleartext_hits = []

    while pos + 16 <= size:
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(f"{endian}IIII", mm[pos : pos + 16])
        pkt_start = pos + 16
        pkt_end = pkt_start + incl_len

        if pkt_end > size:
            report.findings.append(
                ForensicFinding("ANOMALY", "TRUNCATED_PACKET", f"Packet #{packet_count + 1} exceeds capture bounds.", pos)
            )
            break

        packet_count += 1
        pkt = mm[pkt_start:pkt_end]

        # LinkType 1 = Ethernet II (14-byte header)
        if linktype == 1 and len(pkt) >= 34:
            (ethertype,) = struct.unpack(">H", pkt[12:14])
            if ethertype == 0x0800:  # IPv4
                ver_ihl = pkt[14]
                ihl = (ver_ihl & 0x0F) * 4
                proto_num = pkt[23]
                src_ip = ".".join(str(b) for b in pkt[26:30])
                dst_ip = ".".join(str(b) for b in pkt[30:34])
                src_ips[f"{src_ip} -> {dst_ip}"] += 1

                proto_name = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto_num, f"IP_PROTO_{proto_num}")
                protocols[proto_name] += 1

                # Inspect TCP payload for unencrypted HTTP/cleartext metadata leaks
                l4_offset = 14 + ihl
                if proto_num == 6 and len(pkt) >= l4_offset + 20:
                    tcp_data_offset = ((pkt[l4_offset + 12] >> 4) & 0x0F) * 4
                    payload = pkt[l4_offset + tcp_data_offset :]
                    if any(sig in payload for sig in (b"GET ", b"POST ", b"Authorization:", b"User-Agent:")):
                        cleartext_hits.append(f"Pkt #{packet_count} ({src_ip}->{dst_ip})")

        pos = pkt_end

    report.extracted_metadata["pcap_version"] = f"{v_maj}.{v_min}"
    report.extracted_metadata["packet_count"] = packet_count
    report.extracted_metadata["l4_protocols"] = dict(protocols)
    report.extracted_metadata["top_flows"] = dict(src_ips.most_common(5))

    if cleartext_hits:
        report.findings.append(
            ForensicFinding(
                severity="WARN",
                category="CLEARTEXT_HTTP_LEAK",
                message=f"Detected unencrypted HTTP headers in {len(cleartext_hits)} packet(s): {', '.join(cleartext_hits[:3])}.",
            )
        )

# 6. Main Inspection Pipeline
def inspect_file(filepath: str) -> ForensicReport:
    if not os.path.isfile(filepath):
        raise FileNotFoundError(f"Target file not found: {filepath}")

    size = os.path.getsize(filepath)
    ext = os.path.splitext(filepath)[1].lower().lstrip(".") or "none"

    if size == 0:
        return ForensicReport(
            filename=os.path.basename(filepath),
            size_bytes=0,
            sha256="",
            declared_extension=ext,
            detected_format="EMPTY",
            shannon_entropy=0.0,
            trailing_bytes_after_eof=0,
            findings=[ForensicFinding("WARN", "EMPTY_FILE", "File has 0 bytes.")],
        )

    with open(filepath, "rb") as f:
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            sha256_hash = hashlib.sha256(mm).hexdigest()
            detected = detect_magic_format(mm)
            entropy = calculate_shannon_entropy(mm[: min(size, 1024 * 1024)])

            report = ForensicReport(
                filename=os.path.basename(filepath),
                size_bytes=size,
                sha256=sha256_hash,
                declared_extension=ext,
                detected_format=detected,
                shannon_entropy=entropy,
                trailing_bytes_after_eof=0,
            )

            # Flag extension spoofing (e.g., an ELF binary or ZIP renamed to .pdf)
            ext_map = {"jpg": "JPEG", "jpeg": "JPEG", "png": "PNG", "pdf": "PDF"}
            expected_fmt = ext_map.get(ext)
            if expected_fmt and detected != "UNKNOWN" and expected_fmt != detected:
                report.findings.append(
                    ForensicFinding(
                        severity="ANOMALY",
                        category="EXTENSION_SPOOFING",
                        message=f"Declared .{ext} extension conflicts with binary magic header ({detected}).",
                        offset=0,
                    )
                )

            if detected == "PNG":
                analyze_png(mm, report)
            elif detected == "PDF":
                analyze_pdf(mm, report)
            elif detected == "JPEG":
                analyze_jpeg(mm, report)
            elif detected in ("PCAP_LE", "PCAP_BE"):
                analyze_pcap(mm, report, little_endian=(detected == "PCAP_LE"))

            if entropy > 7.95:
                report.findings.append(
                    ForensicFinding(
                        severity="INFO",
                        category="HIGH_ENTROPY",
                        message=f"Near-maximal Shannon entropy ({entropy} bits/byte)—indicates heavy compression or encryption.",
                    )
                )

            return report


def main() -> None:
    parser = argparse.ArgumentParser(
        description="PROVENANCE // Structural Binary & Metadata Forensics Engine"
    )
    parser.add_argument("target", help="Path to file to inspect (PDF, PNG, JPEG, or binary)")
    parser.add_argument("--json", action="store_true", help="Emit raw JSON forensic report")
    args = parser.parse_args()

    report = inspect_file(args.target)

    if args.json:
        print(json.dumps(asdict(report), indent=2))
        return

    print("=" * 68)
    print(f"PROVENANCE FORENSIC REPORT // {report.filename}")
    print("=" * 68)
    print(f"Size       : {report.size_bytes:,} bytes")
    print(f"SHA-256    : {report.sha256}")
    print(f"Format     : Declared=.{report.declared_extension} | Magic={report.detected_format}")
    print(f"Entropy    : {report.shannon_entropy} / 8.0000 bits/byte")
    print(f"Post-EOF   : {report.trailing_bytes_after_eof} trailing bytes")
    print("-" * 68)

    if report.extracted_metadata:
        print("EXTRACTED STRUCTURAL METADATA:")
        for k, v in report.extracted_metadata.items():
            print(f"  • {k}: {v}")
        print("-" * 68)

    print(f"FORENSIC FINDINGS ({len(report.findings)}):")
    if not report.findings:
        print("  [OK] No structural anomalies detected.")
    for f in report.findings:
        offset_str = f" @ offset 0x{f.offset:X}" if f.offset is not None else ""
        print(f"  [{f.severity}] {f.category}{offset_str}: {f.message}")
    print("=" * 68)


if __name__ == "__main__":
    main()