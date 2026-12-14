import os
import struct
import zlib

os.makedirs("samples", exist_ok=True)


def make_png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


# 1. Create a tampered PNG with tEXt metadata + hidden high-entropy trailing bytes past IEND
png_sig = b"\x89PNG\r\n\x1a\n"
ihdr = make_png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
text = make_png_chunk(b"tEXt", b"Software\x00ProvenanceTestForge v1.0")
idat = make_png_chunk(b"IDAT", zlib.compress(b"\x00\xff\xff\xff"))
iend = make_png_chunk(b"IEND", b"")
hidden_payload = os.urandom(512)  # 512 bytes of high-entropy random data after EOF

with open("samples/tampered_image.png", "wb") as f:
    f.write(png_sig + ihdr + text + idat + iend + hidden_payload)

# 2. Create a multi-revision PDF with diverging timestamps and incremental %%EOF edits
pdf_content = b"""%PDF-1.7
1 0 obj
<< /Type /Catalog /Pages 2 0 R >>
endobj
2 0 obj
<< /Type /Pages /Kids [] /Count 0 >>
endobj
3 0 obj
<< /Author (GhostEditor_Alpha) /Producer (CustomScript 0.9) /CreationDate (D:20260110120000Z) /ModDate (D:20261118143000Z) >>
endobj
xref
0 4
0000000000 65535 f 
startxref
250
%%EOF
% Incremental revision appended later
3 0 obj
<< /Author (Sanitized_User) /Producer (Acrobat Distiller) /CreationDate (D:20260110120000Z) /ModDate (D:20261118150000Z) >>
endobj
startxref
410
%%EOF
"""

with open("samples/edited_document.pdf", "wb") as f:
    f.write(pdf_content)

# 3. Synthesize a valid PCAP capture containing an Ethernet -> IPv4 -> TCP cleartext HTTP packet
pcap_global = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
eth_hdr = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + struct.pack(">H", 0x0800)
http_payload = b"GET /admin/export HTTP/1.1\r\nHost: internal.lab\r\nUser-Agent: ReconBot/1.0\r\n\r\n"
tcp_hdr = struct.pack(">HHIIBBHHH", 54321, 80, 1000, 1, (5 << 4), 0x18, 65535, 0, 0)
ip_total_len = 20 + len(tcp_hdr) + len(http_payload)
ip_hdr = struct.pack(
    ">BBHHHBBH4s4s",
    0x45, 0, ip_total_len, 1, 0, 64, 6, 0,
    bytes([192, 168, 1, 42]), bytes([10, 0, 0, 15])
)
frame = eth_hdr + ip_hdr + tcp_hdr + http_payload
pkt_rec = struct.pack("<IIII", 1733150000, 125000, len(frame), len(frame)) + frame

with open("samples/capture_sample.pcap", "wb") as f:
    f.write(pcap_global + pkt_rec)

print("Generated samples/tampered_image.png, samples/edited_document.pdf, and samples/capture_sample.pcap")