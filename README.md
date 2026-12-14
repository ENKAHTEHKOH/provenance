\# Provenance — Digital File \& Metadata Authenticity Inspector



A lightweight, zero-dependency forensic tool for inspecting the internal binary structure of images (`PNG`, `JPEG`), `PDF` documents, and network capture (`PCAP`) files.



\*\*Live Interactive Workbench:\*\* \[Try Provenance in Your Browser](https://portfolio.blessingredxmongwe42.workers.dev/artifacts/provenance.html)



\## Overview

Surface-level file extensions and metadata tags are easily altered or stripped. Inspired by peer-reviewed research on structural metadata forensics, \*\*Provenance\*\* analyses low-level file signatures, chunk boundaries, revision markers, and byte randomness (Shannon entropy) to highlight silent post-creation edits or concealed trailing data.



\## Key Capabilities

\- \*\*Magic-Byte Signature Verification:\*\* Detects mismatches between a file's extension and its true binary header.

\- \*\*Structural Container Inspection:\*\* Parses `PNG` chunks, `JPEG` markers, and `PDF` incremental `%%EOF` revision markers.

\- \*\*Trailing Payload \& Entropy Analysis:\*\* Flags unexpected data appended after standard end-of-file markers and measures byte randomness.

\- \*\*Privacy-First Execution:\*\* Runs locally via Python's standard library with zero external network calls.



\## Usage

```bash

\# Inspect any local image, PDF, or PCAP file

python provenance.py path/to/document.pdf

