****5G PCAP Insights****  

PCAP/PCAPNG analyzer for exploring protocol layers, 5G Core traffic indicators, TCP conversations, and file-transmission evidence.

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

File signatures include PDF, JPEG, PNG, GIF, ZIP-based Office files (including XLSX candidates), legacy XLS/OLE and GZIP. Text and CSV generally need MIME/filename/application context.

Open the local URL printed by Streamlit, normally http://localhost:8501 OR ask NKS for the URL.

Use Wireshark to validate full information elements and procedures.

NR-Uu PHY/MAC/RLC/PDCP radio traces are not normally visible in a core-side Ethernet PCAP.

HTTPS/TLS content is encrypted. Without TLS session keys, the app cannot identify the actual file inside encrypted traffic.

