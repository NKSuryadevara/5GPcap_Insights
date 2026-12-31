import io
import os
import re
import json
import math
import hashlib
import tempfile
from collections import Counter, defaultdict

import pandas as pd
import streamlit as st
from scapy.all import PcapReader, IP, IPv6, TCP, UDP, SCTP, Raw, Ether, ARP

st.set_page_config(page_title="5G PCAP Insights by NKS", page_icon="", layout="wide")

st.title("5G PCAP Insights by NKS")
st.caption("Protocol sequence • 5G Core visibility • Application traffic • File transmission evidence")

st.info(
    "Upload a PCAP/PCAPNG capture. The analyzer inspects packet headers and payloads, "
    "looks for 5G protocol signatures, reconstructs basic TCP byte streams, and searches "
    "for recognizable file formats. Encrypted TLS traffic generally cannot reveal file contents."
)

PORT_NAMES = {
    80: "HTTP", 443: "HTTPS/TLS", 53: "DNS", 3306: "MySQL",
    5432: "PostgreSQL", 5001: "Application (TCP/5001)",
    2152: "GTP-U", 8805: "PFCP", 38412: "NGAP/SCTP"
}

FILE_SIGNATURES = [
    ("PDF", ".pdf", b"%PDF-", "application/pdf"),
    ("JPEG image", ".jpg", b"\xff\xd8\xff", "image/jpeg"),
    ("PNG image", ".png", b"\x89PNG\r\n\x1a\n", "image/png"),
    ("GIF image", ".gif", b"GIF87a", "image/gif"),
    ("GIF image", ".gif", b"GIF89a", "image/gif"),
    ("ZIP-based Office file (XLSX/DOCX/PPTX)", ".zip", b"PK\x03\x04",
     "application/zip"),
    ("Legacy Excel/OLE document", ".xls", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
     "application/vnd.ms-excel"),
    ("GZIP file", ".gz", b"\x1f\x8b\x08", "application/gzip"),
]

def safe_name(s):
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", s)[:80] or "file"

def endpoint(ip, port):
    return f"{ip}:{port}" if port is not None else str(ip)

def parse_capture(uploaded):
    packets = []
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".pcap")
    try:
        tmp.write(uploaded.getvalue())
        tmp.close()
        with PcapReader(tmp.name) as reader:
            for idx, pkt in enumerate(reader, 1):
                try:
                    ts = float(pkt.time)
                except Exception:
                    ts = None
                row = {
                    "number": idx, "time": ts, "packet": pkt,
                    "src": None, "dst": None, "sport": None, "dport": None,
                    "transport": "Other", "length": len(pkt),
                    "protocols": [], "payload": b"", "is_gtpu": False,
                    "inner_src": None, "inner_dst": None, "gtpu_type": None,
                    "pfcp_type": None
                }
                if ARP in pkt:
                    row["protocols"].append("ARP")
                if IP in pkt:
                    ip = pkt[IP]
                    row["src"], row["dst"] = ip.src, ip.dst
                    row["protocols"].append("IPv4")
                elif IPv6 in pkt:
                    ip = pkt[IPv6]
                    row["src"], row["dst"] = ip.src, ip.dst
                    row["protocols"].append("IPv6")

                if TCP in pkt:
                    t = pkt[TCP]
                    row.update(sport=int(t.sport), dport=int(t.dport), transport="TCP")
                    row["protocols"].append("TCP")
                    if Raw in pkt:
                        row["payload"] = bytes(pkt[Raw].load)
                elif UDP in pkt:
                    u = pkt[UDP]
                    row.update(sport=int(u.sport), dport=int(u.dport), transport="UDP")
                    row["protocols"].append("UDP")
                    if Raw in pkt:
                        row["payload"] = bytes(pkt[Raw].load)
                    if 2152 in (int(u.sport), int(u.dport)):
                        row["protocols"].append("GTP-U")
                        data = row["payload"]
                        # GTPv1-U: flags(1), message type(1), length(2), TEID(4)
                        if len(data) >= 8:
                            row["gtpu_type"] = data[1]
                            row["is_gtpu"] = True
                            if data[1] == 255:
                                row["protocols"].append("G-PDU")
                            hdr_len = 8
                            if data[0] & 0x07:
                                hdr_len = 12
                                if len(data) >= 12:
                                    next_ext = data[11]
                                    pos = 12
                                    # Walk a limited extension-header chain safely.
                                    while next_ext and pos < min(len(data), 128):
                                        ext_len = data[pos] * 4
                                        if ext_len <= 0 or pos + ext_len > len(data):
                                            break
                                        next_ext = data[pos + ext_len - 1]
                                        pos += ext_len
                                    hdr_len = pos
                            inner = data[hdr_len:]
                            if inner:
                                ver = inner[0] >> 4
                                try:
                                    if ver == 4 and len(inner) >= 20:
                                        ihl = (inner[0] & 15) * 4
                                        row["inner_src"] = ".".join(str(x) for x in inner[12:16])
                                        row["inner_dst"] = ".".join(str(x) for x in inner[16:20])
                                    elif ver == 6 and len(inner) >= 40:
                                        import ipaddress
                                        row["inner_src"] = str(ipaddress.IPv6Address(inner[8:24]))
                                        row["inner_dst"] = str(ipaddress.IPv6Address(inner[24:40]))
                                except Exception:
                                    pass
                    if 8805 in (int(u.sport), int(u.dport)):
                        row["protocols"].append("PFCP")
                        if row["payload"]:
                            row["pfcp_type"] = row["payload"][1] if len(row["payload"]) > 1 else None
                elif SCTP in pkt:
                    s = pkt[SCTP]
                    row.update(sport=int(s.sport), dport=int(s.dport), transport="SCTP")
                    row["protocols"].append("SCTP")
                    if 38412 in (int(s.sport), int(s.dport)):
                        row["protocols"].append("NGAP candidate")
                    if Raw in pkt:
                        row["payload"] = bytes(pkt[Raw].load)

                # Port-based application hints
                ports = {row["sport"], row["dport"]}
                for port, name in PORT_NAMES.items():
                    if port in ports and name not in row["protocols"]:
                        row["protocols"].append(name)
                if row["payload"]:
                    if b"HTTP/" in row["payload"] or b"GET " in row["payload"] or b"POST " in row["payload"]:
                        row["protocols"].append("HTTP payload signature")
                    if b"application/pdf" in row["payload"].lower():
                        row["protocols"].append("PDF MIME header")
                packets.append(row)
    finally:
        try:
            os.unlink(tmp.name)
        except Exception:
            pass
    return packets

def tcp_streams(rows):
    """Basic directional TCP reassembly ordered by sequence number; handles retransmissions simply."""
    flows = defaultdict(list)
    for r in rows:
        p = r["packet"]
        if TCP in p and r["payload"] and r["src"] is not None:
            seq = int(p[TCP].seq)
            key = (r["src"], r["sport"], r["dst"], r["dport"])
            flows[key].append((seq, r["payload"], r["number"]))
    result = []
    for key, segments in flows.items():
        segments.sort(key=lambda x: x[0])
        assembled = bytearray()
        next_seq = None
        for seq, data, pktno in segments:
            if next_seq is None:
                assembled.extend(data)
                next_seq = seq + len(data)
            elif seq + len(data) <= next_seq:
                continue
            elif seq <= next_seq:
                assembled.extend(data[next_seq - seq:])
                next_seq = seq + len(data)
            else:
                # Preserve a marker for missing bytes; do not pretend the stream is contiguous.
                assembled.extend(b"\n[...TCP GAP...]\n")
                assembled.extend(data)
                next_seq = seq + len(data)
        result.append((key, bytes(assembled), len(segments)))
    return result

def find_files(blobs):
    found = []
    seen = set()
    for source, data, meta in blobs:
        lower = data.lower()
        # Header signatures
        for label, ext, sig, mime in FILE_SIGNATURES:
            start = 0
            while True:
                pos = data.find(sig, start)
                if pos < 0:
                    break
                key = (label, source, pos)
                if key not in seen:
                    seen.add(key)
                    found.append({
                        "File type": label, "Extension": ext, "MIME": mime,
                        "Evidence source": source, "Offset": pos,
                        "Evidence": sig.hex(" ") if len(sig) < 12 else sig[:12].hex(" "),
                        "Confidence": "Signature match",
                        "Bytes available after signature": max(0, len(data)-pos)
                    })
                start = pos + 1
        # MIME and filename hints, useful when payload is not a complete file.
        for match in re.finditer(rb'content-type:\s*([^\r\n;]+)', lower):
            mime = match.group(1).decode("latin1", "replace").strip()
            if any(x in mime for x in ("pdf", "image/", "spreadsheet", "excel", "text/plain", "csv")):
                found.append({
                    "File type": "MIME: " + mime, "Extension": "—", "MIME": mime,
                    "Evidence source": source, "Offset": match.start(),
                    "Evidence": "Content-Type header", "Confidence": "MIME header",
                    "Bytes available after signature": max(0, len(data)-match.start())
                })
        for match in re.finditer(rb'filename\*?=(?:utf-8\'\')?"?([^";\r\n]+)', data, re.I):
            filename = match.group(1).decode("latin1", "replace").strip()
            found.append({
                "File type": "Filename: " + filename, "Extension": os.path.splitext(filename)[1],
                "MIME": "From HTTP header", "Evidence source": source,
                "Offset": match.start(), "Evidence": "Content-Disposition filename",
                "Confidence": "Filename header", "Bytes available after signature": max(0, len(data)-match.start())
            })
    return found

def protocol_counts(rows):
    c = Counter()
    for r in rows:
        for p in set(r["protocols"]):
            c[p] += 1
    return c

def fmt_time(ts):
    if ts is None:
        return "—"
    return pd.to_datetime(ts, unit="s", utc=True).strftime("%Y-%m-%d %H:%M:%S UTC")

uploaded = st.file_uploader("Upload a PCAP or PCAPNG file", type=["pcap", "pcapng"])
if uploaded:
    with st.spinner("Reading packets and inspecting protocol layers..."):
        try:
            rows = parse_capture(uploaded)
        except Exception as e:
            st.error(f"Could not parse this capture: {e}")
            st.stop()

    if not rows:
        st.warning("No packets were decoded.")
        st.stop()

    counts = protocol_counts(rows)
    times = [r["time"] for r in rows if r["time"] is not None]
    duration = max(times)-min(times) if len(times) > 1 else 0
    total_bytes = sum(r["length"] for r in rows)

    st.success(f"Loaded {len(rows):,} packets from {uploaded.name}")
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Packets", f"{len(rows):,}")
    m2.metric("Capture size", f"{total_bytes/1024/1024:.2f} MB")
    m3.metric("Duration", f"{duration:.2f} s")
    m4.metric("Protocols detected", len(counts))
    st.caption(f"First packet: {fmt_time(min(times) if times else None)}  |  Last packet: {fmt_time(max(times) if times else None)}")

    streams = tcp_streams(rows)
    blobs = []
    for r in rows:
        if r["payload"]:
            blobs.append((f"Packet #{r['number']}", r["payload"], {}))
    for key, data, nseg in streams:
        blobs.append((f"TCP stream {key[0]}:{key[1]} → {key[2]}:{key[3]}", data, {"segments": nseg}))
    files = find_files(blobs)

    st.divider()
    st.header("10-step guided analysis")

    # Step 1
    with st.expander("1. Capture overview and timeline", expanded=True):
        st.write("**Objective:** establish the capture size, time span, packet volume and broad contents before interpreting individual protocols.")
        st.markdown("A PCAP is a time-ordered record of frames visible at the capture point. It does not automatically contain every interface or every layer of a 5G network.")
        st.graphviz_chart("""digraph G {rankdir=LR; node [shape=box,style="rounded,filled",fillcolor="#eaf3fb"]; A [label="Capture begins"]; B [label="Packets recorded\nwith timestamps"]; C [label="Capture ends"]; A->B->C;}""", use_container_width=True)
        st.markdown("**Teaching point:** first establish *where* the capture was taken. A core-side capture, gNB-side capture and UE-side capture can show different protocol layers.")
        st.write(f"**Packets:** {len(rows):,} · **Bytes:** {total_bytes:,} · **Duration:** {duration:.2f} seconds")
        if times:
            st.write(f"**Start:** {fmt_time(min(times))} · **End:** {fmt_time(max(times))}")
        size_df = pd.DataFrame([{"Packet": r["number"], "Time (UTC)": fmt_time(r["time"]), "Length": r["length"]} for r in rows[:5000]])
        st.dataframe(size_df, use_container_width=True, hide_index=True)

    # Step 2
    with st.expander("2. Link layer and local network discovery"):
        st.write("**Objective:** explain how devices on the same local Ethernet segment discover one another.")
        st.graphviz_chart("""digraph G {rankdir=LR; node [shape=box,style="rounded,filled",fillcolor="#eaf3fb"]; A [label="Host A\nNeeds destination MAC"]; B [label="ARP Request\nWho has this IP?"]; C [label="ARP Reply\nIP → MAC mapping"]; D [label="Host B"]; A->B->C->D;}""", use_container_width=True)
        st.markdown("**Description:** ARP resolves an IPv4 address to a MAC address on a local network. ARP is not a 5G Core protocol; it is a supporting link-layer protocol that may appear in Ethernet captures.")
        st.code("arp", language="text")
        arp_count = counts.get("ARP", 0)
        st.metric("ARP packets", arp_count)
        macs = Counter()
        for r in rows:
            p = r["packet"]
            if Ether in p:
                macs[p[Ether].src] += 1
                macs[p[Ether].dst] += 1
        if macs:
            st.dataframe(pd.DataFrame(macs.most_common(20), columns=["MAC address", "Packet appearances"]), use_container_width=True)

    # Step 3
    with st.expander("3. IP addressing and device conversations"):
        st.markdown("**Objective:** identify which IP endpoints exchange packets and distinguish outer tunnel endpoints from inner UE addresses.")
        st.graphviz_chart("""digraph G {rankdir=LR; node [shape=box,style="rounded,filled",fillcolor="#eaf3fb"]; A [label="Outer IP header\nTunnel endpoints"]; B [label="GTP-U tunnel"]; C [label="Inner IP header\nUE ↔ application"]; A->B->C;}""", use_container_width=True)
        conv = Counter()
        for r in rows:
            if r["src"] and r["dst"]:
                conv[(r["src"], r["dst"])] += 1
        df = pd.DataFrame([{"Source": a, "Destination": b, "Packets": n} for (a,b),n in conv.most_common(40)])
        st.dataframe(df, use_container_width=True, hide_index=True)
        inner = Counter()
        for r in rows:
            if r["inner_src"] and r["inner_dst"]:
                inner[(r["inner_src"], r["inner_dst"])] += 1
        if inner:
            st.subheader("Inner IP conversations found inside GTP-U")
            st.dataframe(pd.DataFrame([{"Inner source":a,"Inner destination":b,"Packets":n} for (a,b),n in inner.most_common(30)]), use_container_width=True, hide_index=True)

    # Step 4
    with st.expander("4. DNS and service discovery"):
        st.write("**Objective:** identify name-resolution traffic that may occur before an application connection.")
        st.graphviz_chart("""digraph G {rankdir=LR; node [shape=box,style="rounded,filled",fillcolor="#eaf3fb"]; A [label="UE / client"]; B [label="DNS query\nname → address"]; C [label="DNS resolver"]; D [label="DNS response\nIP address"]; A->B->C->D;}""", use_container_width=True)
        st.markdown("**Description:** DNS translates domain names into IP addresses. DNS may precede an application connection, but it may be absent when an IP is already known or cached.")
        st.code("dns", language="text")
        dns_rows = []
        for r in rows:
            p = r["packet"]
            if UDP in p and (p[UDP].sport == 53 or p[UDP].dport == 53):
                dns_rows.append({"Packet":r["number"],"Source":r["src"],"Destination":r["dst"],"Direction":"Query/response (inspect DNS flags)"})
        st.metric("DNS packets by port", len(dns_rows))
        if dns_rows:
            st.dataframe(pd.DataFrame(dns_rows[:300]), use_container_width=True, hide_index=True)

    # Step 5
    with st.expander("5. 5G access signalling: NGAP over SCTP"):
        st.write("**Objective:** show the 5G control-plane signalling path between the gNB and AMF.")
        st.graphviz_chart("""digraph G {rankdir=LR; node [shape=box,style="rounded,filled",fillcolor="#e8f2ff"]; A [label="5G gNB"]; B [label="NGAP\nSCTP / 38412"]; C [label="AMF\nAccess & mobility management"]; A->B->C;}""", use_container_width=True)
        st.markdown("**Description:** NGAP (Next Generation Application Protocol) carries control signalling between the gNB and AMF. Procedures can include Initial UE Message, UE context management and PDU Session Resource Setup. These individual procedures must be confirmed by decoding the SCTP payload; port 38412 alone identifies an NGAP candidate.")
        st.code("sctp.port == 38412", language="text")
        ngap = [r for r in rows if "NGAP candidate" in r["protocols"]]
        st.metric("SCTP packets using port 38412", len(ngap))
        if ngap:
            st.dataframe(pd.DataFrame([{"Packet":r["number"],"Source":endpoint(r["src"],r["sport"]),"Destination":endpoint(r["dst"],r["dport"]),"Length":r["length"]} for r in ngap]), use_container_width=True, hide_index=True)
        else:
            st.warning("No SCTP/38412 packets detected. This capture may not include the gNB–AMF interface.")

    # Step 6
    with st.expander("6. 5G session control: PFCP"):
        st.write("**Objective:** explain how the SMF controls packet forwarding behaviour in the UPF.")
        st.graphviz_chart("""digraph G {rankdir=LR; node [shape=box,style="rounded,filled",fillcolor="#e8f6f1"]; A [label="SMF\nSession management"]; B [label="PFCP\nUDP / 8805"]; C [label="UPF\nUser-plane forwarding"]; A->B [dir=both]; B->C [dir=both];}""", use_container_width=True)
        st.markdown("**Description:** PFCP is commonly used on the N4 interface between SMF and UPF. It supports heartbeat, session establishment, modification, deletion and reporting messages. The SMF provides session/forwarding rules; the UPF applies them to user traffic.")
        st.code("udp.port == 8805", language="text")
        pfcp = [r for r in rows if "PFCP" in r["protocols"]]
        st.metric("PFCP candidate packets", len(pfcp))
        pfcp_names = {1:"Heartbeat Request",2:"Heartbeat Response",50:"Session Establishment Request",51:"Session Establishment Response",52:"Session Modification Request",53:"Session Modification Response",54:"Session Deletion Request",55:"Session Deletion Response",56:"Session Report Request",57:"Session Report Response"}
        if pfcp:
            pcounts = Counter(r["pfcp_type"] for r in pfcp)
            st.dataframe(pd.DataFrame([{"Message type":k,"Meaning":pfcp_names.get(k,"Other/unknown"),"Packets":v} for k,v in sorted(pcounts.items(), key=lambda x: str(x[0]))]), use_container_width=True, hide_index=True)
        else:
            st.warning("No UDP/8805 packets detected.")

    # Step 7
    with st.expander("7. 5G user plane: GTP-U tunnelling"):
        st.write("**Objective:** demonstrate how user IP packets are carried through a GTP-U tunnel.")
        st.graphviz_chart("""digraph G {rankdir=TB; node [shape=box,style="rounded,filled"]; A [label="Outer IP header\nTunnel endpoints",fillcolor="#dceeff"]; B [label="UDP header\nPort 2152",fillcolor="#dceeff"]; C [label="GTP-U header\nG-PDU type 255 · TEID",fillcolor="#dff4e8"]; D [label="Inner IP packet\nUE IP → destination IP",fillcolor="#eee8ff"]; A->B->C->D;}""", use_container_width=True)
        st.markdown("**Description:** GTP-U (GPRS Tunnelling Protocol – User Plane) carries user data through a tunnel. The outer IP/UDP/GTP-U headers transport the packet; the inner IP packet represents the original UE traffic. TEID (Tunnel Endpoint Identifier) identifies the tunnel context at the receiving endpoint.")
        st.code("udp.port == 2152", language="text")
        gtpu = [r for r in rows if r["is_gtpu"]]
        st.metric("GTP-U candidate packets", len(gtpu))
        if gtpu:
            types = Counter(r["gtpu_type"] for r in gtpu)
            st.write("GTP message types:", dict(types))
            gdf = pd.DataFrame([{"Packet":r["number"],"Outer source":r["src"],"Outer destination":r["dst"],"GTP type":r["gtpu_type"],"Inner source":r["inner_src"] or "Not decoded","Inner destination":r["inner_dst"] or "Not decoded"} for r in gtpu[:1000]])
            st.dataframe(gdf, use_container_width=True, hide_index=True)
        else:
            st.warning("No UDP/2152 GTP-U candidates detected.")

    # Step 8
    with st.expander("8. Transport layer: TCP, UDP and SCTP"):
        trans = Counter(r["transport"] for r in rows)
        st.bar_chart(pd.DataFrame({"Packets":trans}))
        st.graphviz_chart("""digraph G {rankdir=LR; node [shape=box,style="rounded,filled",fillcolor="#edf5ff"]; A [label="IP layer"]; B [label="TCP\nReliable byte stream"]; C [label="UDP
Datagrams"]; D [label="SCTP\nMessage-oriented transport"]; A->B; A->C; A->D;}""", use_container_width=True)
        st.write("**Description:** TCP provides a reliable, ordered byte stream and is common for web/database traffic. UDP carries datagrams and is used by DNS, PFCP and GTP-U. SCTP is a message-oriented transport used by NGAP. TCP retransmissions, out-of-order segments and capture gaps can affect stream reconstruction.")
        st.write("TCP provides reliable byte streams; UDP is connectionless and carries protocols such as DNS, PFCP and GTP-U; SCTP carries NGAP signalling.")
        st.write("TCP streams reconstructed:", len(streams))

    # Step 9
    with st.expander("9. Application protocols and services"):
        st.graphviz_chart("""digraph G {rankdir=TB; node [shape=box,style="rounded,filled",fillcolor="#edf5ff"]; A [label="IP connectivity / 5G user plane"]; B [label="Application traffic"]; C [label="HTTP / HTTPS"]; D [label="MySQL / PostgreSQL"]; E [label="DNS"]; A->B; B->C; B->D; B->E;}""", use_container_width=True)
        st.markdown("**Description:** after user traffic reaches its destination, application protocols provide services. HTTP/HTTPS carry web requests; DNS resolves names; MySQL (TCP/3306) and PostgreSQL (TCP/5432) carry database traffic. Port matching is an indicator, not proof of the exact operation. HTTPS payloads remain encrypted unless suitable TLS keys are available.")
        st.code("http  |  tls  |  tcp.port == 3306  |  tcp.port == 5432  |  dns", language="text")
        app_names = ["HTTP","HTTPS/TLS","DNS","MySQL","PostgreSQL","Application (TCP/5001)","HTTP payload signature"]
        app_df = pd.DataFrame([{"Protocol/service":p,"Packets":counts.get(p,0)} for p in app_names])
        st.dataframe(app_df, use_container_width=True, hide_index=True)
        st.warning("Port-based identification is a hint, not proof of application semantics. TLS payloads are encrypted unless decryption keys are available.")

    # Step 10
    with st.expander("10. File transmission evidence and extraction limits", expanded=True):
        st.write("**Objective:** identify evidence of PDF, image, Excel and text/CSV transmission in visible packet payloads or reconstructed TCP streams.")
        st.graphviz_chart("""digraph G {rankdir=LR; node [shape=box,style="rounded,filled",fillcolor="#edf5ff"]; A [label="Captured payloads"]; B [label="TCP stream assembly"]; C [label="File signatures\nPDF / JPEG / PNG / GIF / XLS"]; D [label="MIME / filename headers\nPDF / image / CSV / text"]; E [label="Evidence report\nnot always full recovery"]; A->B; A->C; B->C; A->D; C->E; D->E;}""", use_container_width=True)
        st.markdown("**Description:** PDF can be recognized by `%PDF-`; JPEG/PNG/GIF have known signatures; legacy XLS may use an OLE signature. XLSX is ZIP-based, so a ZIP signature alone cannot distinguish it from DOCX/PPTX. TXT/CSV have no universal magic signature and need MIME headers, filenames or content inspection. HTTPS usually hides file content without decryption keys.")
        st.write("The analyzer searches packet payloads and reconstructed directional TCP streams for file signatures, MIME headers and HTTP filenames.")
        if files:
            fdf = pd.DataFrame(files)
            st.success(f"Found {len(files)} file-related evidence item(s). A signature/header match does not always mean the entire file was captured.")
            st.dataframe(fdf, use_container_width=True, hide_index=True)
            st.download_button("Download file evidence CSV", fdf.to_csv(index=False).encode(), "file_evidence.csv", "text/csv")
        else:
            st.warning("No supported file signatures or MIME/filename indicators were found in visible payloads.")
        st.markdown("""
        **Interpretation guide**
        - **PDF:** `%PDF-` signature.
        - **JPEG/PNG/GIF:** image magic bytes.
        - **Excel `.xlsx`:** ZIP container signature; this is not enough by itself to distinguish XLSX from DOCX/PPTX. Confirm ZIP contents such as `xl/workbook.xml` when the complete archive is available.
        - **Legacy `.xls`:** OLE compound-document signature.
        - **TXT/CSV:** no reliable universal magic signature. These require HTTP MIME/filename headers, application context, or manual content inspection.
        - **HTTPS/TLS:** filenames and file contents are normally hidden without TLS decryption.
        """)

    st.divider()
    st.header("Overall 5G architecture – pictorial summary")
    st.graphviz_chart("""digraph FiveG {rankdir=TB; node [shape=box,style=\"rounded,filled\",fillcolor=\"#eaf3fb\"]; UE [label=\"5G UE\\nInner UE IP\"]; GNB [label=\"Commercial gNB\"]; AMF [label=\"AMF\\nAccess & mobility\"]; SMF [label=\"SMF\\nSession management\"]; UPF [label=\"UPF\\nUser-plane forwarding\"]; MEC [label=\"MEC / application server\"]; NET [label=\"Internet / data network\"]; UE->GNB [label=\"Radio access\\nNR-Uu (not decoded in ordinary core PCAP)\"]; GNB->AMF [label=\"NGAP / SCTP 38412\"]; SMF->UPF [label=\"PFCP / UDP 8805\",dir=both]; GNB->UPF [label=\"GTP-U / UDP 2152\"]; UPF->MEC [label=\"Inner IP traffic\"]; UPF->NET [label=\"Inner IP traffic\"]; {rank=same; AMF; SMF;} }""", use_container_width=True)
    st.markdown("**How to explain the figure:** NGAP is the gNB–AMF control interface; PFCP is the SMF–UPF session-control interface; GTP-U carries user-plane packets. The UPF forwards inner IP traffic toward an application/MEC server or an external data network. This is a conceptual architecture: the capture must be checked before assigning a specific IP address to a particular network function.")

    st.divider()
    st.header("Protocol summary")
    summary = pd.DataFrame([{"Protocol / indicator":k,"Packets":v} for k,v in counts.most_common()])
    st.dataframe(summary, use_container_width=True, hide_index=True)
    st.download_button("Download protocol summary CSV", summary.to_csv(index=False).encode(), "protocol_summary.csv", "text/csv")
    st.markdown("**Sequence for teaching:** ARP/IP connectivity → NGAP access signalling → PFCP session control → GTP-U user-plane tunnel → inner TCP/UDP traffic → HTTP/HTTPS/database/application services → file payload indicators. This is a conceptual learning sequence; actual packet timestamps may overlap and a capture may start after a session is already active.")
    st.markdown("**Useful Wireshark filters:** `sctp.port == 38412` (NGAP candidate), `udp.port == 8805` (PFCP), `udp.port == 2152` (GTP-U), `tcp.port == 3306` (MySQL), `tcp.port == 5432` (PostgreSQL), `frame contains \"%PDF-\"` (visible PDF signature).")

    st.header("Instructor notes")
    st.markdown("""
    1. **Control plane:** NGAP (gNB–AMF) and PFCP (SMF–UPF) are signalling/control protocols.
    2. **User plane:** GTP-U transports encapsulated user IP packets.
    3. **Application traffic:** HTTP, DNS, database protocols and file payloads are carried within ordinary IP transport.
    4. **Capture location matters:** a capture on N6/N3/N2 or a host interface sees different protocol layers. NR-Uu radio PHY/MAC/RLC/PDCP generally requires gNB/DU radio-side traces, not an ordinary core-side PCAP.
    5. **Sequence caution:** packets overlap in time. The 10 panels are a teaching workflow, not a claim that every capture records a complete UE registration sequence.
    """)

else:
    st.markdown("### What the application will show")
    cols = st.columns(5)
    for c, title in zip(cols, ["Capture overview", "IP conversations", "NGAP / PFCP", "GTP-U tunnels", "Files & payloads"]):
        c.markdown(f"**{title}**")
    st.markdown("""
    **Supported analysis:** IPv4/IPv6, ARP, TCP, UDP, SCTP, port-based NGAP/PFCP/GTP-U candidates, DNS, HTTP hints, database port hints, and common file signatures.

    **Important Note:** this is a packet-inspection teaching tool, not a complete 3GPP protocol decoder. Use Wireshark alongside it for detailed NGAP/PFCP/GTP information elements and for validating packet-level findings.
    """)
