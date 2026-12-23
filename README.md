# 5G PCAP Insight – Streamlit

A classroom-oriented PCAP/PCAPNG analyzer for exploring protocol layers, 5G Core traffic indicators, TCP conversations, and file-transmission evidence.

## Features

The dashboard presents 10 guided steps:

1. Capture overview and timeline
2. Link layer and ARP
3. IP addressing and conversations
4. DNS and service discovery
5. NGAP candidate traffic (SCTP/38412)
6. PFCP candidate traffic (UDP/8805)
7. GTP-U candidate traffic (UDP/2152), G-PDU type and inner IP hints
8. TCP/UDP/SCTP transport overview
9. Application/service port indicators
10. File signature, MIME and filename evidence

File signatures include PDF, JPEG, PNG, GIF, ZIP-based Office files (including XLSX candidates), legacy XLS/OLE and GZIP. Text and CSV generally need MIME/filename/application context because they do not have a universal magic signature.

## Run locally

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate

pip install -r requirements.txt
streamlit run app.py
```

Open the local URL printed by Streamlit, normally http://localhost:8501.

## Deploy on GitHub + Streamlit Community Cloud

1. Create a GitHub repository, for example `5g-pcap-insight`.
2. Upload `app.py`, `requirements.txt`, and `README.md` to the repository root.
3. Push the files to the `main` branch.
4. Open https://share.streamlit.io/ and sign in with GitHub.
5. Select **New app**, choose the repository, branch `main`, and main file path `app.py`.
6. Deploy.

No secrets or API keys are required.

## Important technical limitations

- **Not a full 3GPP decoder:** NGAP is identified as a candidate by SCTP port 38412; PFCP and GTP-U are identified by UDP ports and basic header parsing. Use Wireshark to validate full information elements and procedures.
- **Capture point matters:** NR-Uu PHY/MAC/RLC/PDCP radio traces are not normally visible in a core-side Ethernet PCAP.
- **Encrypted traffic:** HTTPS/TLS content is encrypted. Without TLS session keys, the app cannot identify the actual file inside encrypted traffic.
- **TCP reconstruction:** the app performs basic directional sequence-number sorting and overlap handling. It is not a production-grade TCP reassembler; retransmissions, out-of-order segments, gaps, multiple concurrent connections and application framing can affect results.
- **File evidence is not always a complete file:** a magic-byte or MIME match proves that an indicator appeared in captured bytes, not necessarily that the complete file was transmitted or reconstructed.
- **Excel:** `.xlsx` is a ZIP container. A `PK` signature alone cannot distinguish XLSX from DOCX/PPTX or other ZIP files. A complete ZIP archive must be inspected for `xl/workbook.xml` to confirm XLSX.
- **TXT/CSV:** these formats have no universal file signature. Detection depends on visible MIME headers, filenames or application context.
- **Large captures:** parsing all packets in memory can require substantial RAM. Start with a short representative capture for classroom demonstrations.

## Suggested classroom sequence

Use the 10 panels in order. Show NGAP and PFCP as control-plane examples, GTP-U as the user-plane tunnel, then inspect the inner IP/application traffic and file indicators. Explain that the panels organize the learning sequence; they do not imply that all events occurred in that exact order in the capture.
