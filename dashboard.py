import streamlit as st
import sqlite3
import pandas as pd
from datetime import datetime
import plotly.graph_objects as go

st.set_page_config(
    page_title="Threat Intelligence",
    layout="wide",
    initial_sidebar_state="collapsed"
)

st.markdown("""
<style>
    .block-container { padding-top: 2rem; padding-bottom: 2rem; }
    .section-title { font-size: 0.7rem; font-weight: 700; letter-spacing: 0.12em;
                     text-transform: uppercase; color: #666; margin-bottom: 1rem;
                     border-bottom: 1px solid #222; padding-bottom: 0.4rem; }
    .verdict-high { background: #1a0a0a; border: 1px solid #5c1a1a;
                    border-left: 3px solid #c0392b; padding: 1rem 1.25rem;
                    border-radius: 4px; margin-bottom: 0.5rem; }
    .verdict-medium { background: #14110a; border: 1px solid #4a3a10;
                      border-left: 3px solid #d4a017; padding: 1rem 1.25rem;
                      border-radius: 4px; margin-bottom: 0.5rem; }
    .verdict-low { background: #0a140a; border: 1px solid #1a4a1a;
                   border-left: 3px solid #27ae60; padding: 1rem 1.25rem;
                   border-radius: 4px; margin-bottom: 0.5rem; }
    .verdict-label-high { font-size: 0.7rem; font-weight: 700; letter-spacing: 0.15em;
                          text-transform: uppercase; color: #c0392b; }
    .verdict-label-medium { font-size: 0.7rem; font-weight: 700; letter-spacing: 0.15em;
                            text-transform: uppercase; color: #d4a017; }
    .verdict-label-low { font-size: 0.7rem; font-weight: 700; letter-spacing: 0.15em;
                         text-transform: uppercase; color: #27ae60; }
    .verdict-text { font-size: 1.1rem; font-weight: 600; color: #f0f0f0; margin-top: 4px; }
    .reason-item { font-size: 0.85rem; color: #aaa; padding: 2px 0; }
    .tag { display: inline-block; font-size: 0.7rem; font-weight: 600;
           letter-spacing: 0.06em; text-transform: uppercase; padding: 2px 8px;
           border-radius: 2px; margin-right: 4px; margin-bottom: 4px; }
    .tag-port { background: #1a2a3a; color: #5b9bd5; border: 1px solid #2a3a4a; }
    .tag-vuln { background: #2a1a1a; color: #e06c6c; border: 1px solid #3a2a2a; }
    .tag-cpe  { background: #1a2a1a; color: #6cbf6c; border: 1px solid #2a3a2a; }
    .divider { border: none; border-top: 1px solid #1e1e1e; margin: 1.5rem 0; }
    div[data-testid="stMetric"] { background: #111; border: 1px solid #1e1e1e;
                                   border-radius: 4px; padding: 0.75rem 1rem; }
    div[data-testid="stMetric"] label { font-size: 0.7rem !important;
                                        letter-spacing: 0.08em; text-transform: uppercase; }
</style>
""", unsafe_allow_html=True)

# ── Header ───────────────────────────────────────────────────────────────────
st.markdown("## Threat Intelligence")
st.caption("IP reputation analysis across AbuseIPDB, VirusTotal, IPinfo, and Shodan InternetDB")
st.markdown("---")

col_input, col_btn = st.columns([5, 1])
with col_input:
    ip = st.text_input("", placeholder="Enter IP address — e.g. 194.165.16.11",
                       label_visibility="collapsed")
with col_btn:
    analyze = st.button("Analyze", use_container_width=True)

if analyze and ip:
    conn = sqlite3.connect("threat_intel.db")
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM abuse_reports WHERE ip_address = ?", (ip,))
    abuse = cursor.fetchone()
    # 0=ip, 1=abuse_confidence_score, 2=total_reports, 3=query_timestamp

    cursor.execute("SELECT * FROM virustotal_reports WHERE ip_address = ?", (ip,))
    vt = cursor.fetchone()
    # 0=ip, 1=malicious, 2=suspicious, 3=harmless, 4=undetected, 5=reputation, 6=query_timestamp

    cursor.execute("SELECT * FROM ipinfo_reports WHERE ip_address = ?", (ip,))
    ipinfo = cursor.fetchone()
    # 0=ip, 1=asn, 2=as_name, 3=as_domain, 4=country, 5=country_code, 6=continent, 7=continent_code, 8=query_timestamp

    cursor.execute("SELECT * FROM internetdb_reports WHERE ip_address = ?", (ip,))
    internetdb = cursor.fetchone()
    # 0=ip, 1=ports, 2=hostnames, 3=cpes, 4=vulns, 5=query_timestamp

    if not any([abuse, vt, ipinfo, internetdb]):
        st.warning(f"No data found for **{ip}**. Run the CLI tool first: `python threat_intel.py {ip}`")
        conn.close()
        st.stop()

    # ── Risk Scoring ──────────────────────────────────────────────────────────
    score = 0
    reasons = []

    if abuse:
        abuse_score = abuse[1]
        total_reports = abuse[2]
        if abuse_score >= 80:
            score += 3
            reasons.append(f"Abuse confidence score {abuse_score}/100")
        elif abuse_score >= 40:
            score += 2
            reasons.append(f"Moderate abuse confidence {abuse_score}/100")
        elif abuse_score >= 10:
            score += 1
            reasons.append(f"Low abuse confidence {abuse_score}/100")
        if abuse_score > 0 and total_reports > 100:
            score += 1
            reasons.append(f"{total_reports} community abuse reports")

    if vt:
        malicious = vt[1]
        suspicious = vt[2]
        reputation = vt[5]
        if malicious >= 10:
            score += 3
            reasons.append(f"{malicious} malicious vendor detections")
        elif malicious >= 5:
            score += 2
            reasons.append(f"{malicious} malicious vendor detections")
        elif malicious >= 1:
            score += 1
            reasons.append(f"{malicious} malicious vendor detection")
        if suspicious >= 3:
            score += 1
            reasons.append(f"{suspicious} suspicious vendor detections")
        if reputation < -10:
            score += 1
            reasons.append(f"Negative reputation score ({reputation})")

    # ── Verdict + Identity ────────────────────────────────────────────────────
    col_verdict, col_identity = st.columns([1, 1], gap="large")

    with col_verdict:
        st.markdown('<div class="section-title">Risk Verdict</div>', unsafe_allow_html=True)

        if score >= 5:
            css_class, label_class = "verdict-high", "verdict-label-high"
            label_text = "High Risk"
            summary = "This IP shows strong indicators of malicious activity across multiple sources."
        elif score >= 2:
            css_class, label_class = "verdict-medium", "verdict-label-medium"
            label_text = "Medium Risk"
            summary = "This IP has mixed signals — treat with caution and investigate further."
        else:
            css_class, label_class = "verdict-low", "verdict-label-low"
            label_text = "Low Risk"
            summary = "No significant threat indicators detected across sources."

        st.markdown(f"""
        <div class="{css_class}">
            <div class="{label_class}">{label_text}</div>
            <div class="verdict-text">{ip}</div>
            <div style="font-size:0.82rem; color:#888; margin-top:6px;">{summary}</div>
        </div>
        """, unsafe_allow_html=True)

        if reasons:
            for r in reasons:
                st.markdown(f'<div class="reason-item">— {r}</div>', unsafe_allow_html=True)

    with col_identity:
        st.markdown('<div class="section-title">Identity & Location</div>', unsafe_allow_html=True)
        if ipinfo:
            st.metric("Organization", ipinfo[2] or "N/A")
            c1, c2 = st.columns(2)
            with c1:
                st.metric("ASN", ipinfo[1] or "N/A")
                st.metric("Country", f"{ipinfo[4]} ({ipinfo[5]})" if ipinfo[4] else "N/A")
            with c2:
                st.metric("Domain", ipinfo[3] or "N/A")
                st.metric("Continent", ipinfo[6] or "N/A")
        else:
            st.info("No IPinfo data available")

    st.markdown('<hr class="divider">', unsafe_allow_html=True)

    # ── AbuseIPDB + VirusTotal ────────────────────────────────────────────────
    col_abuse, col_vt = st.columns([1, 1], gap="large")

    with col_abuse:
        st.markdown('<div class="section-title">AbuseIPDB</div>', unsafe_allow_html=True)
        if abuse:
            abuse_val = abuse[1]
            bar_color = "#c0392b" if abuse_val >= 80 else "#d4a017" if abuse_val >= 40 else "#27ae60"
            st.markdown(f"""
            <div style="margin-bottom:0.75rem;">
                <div style="display:flex; justify-content:space-between;
                            font-size:0.8rem; color:#888; margin-bottom:4px;">
                    <span>Confidence Score</span><span>{abuse_val}/100</span>
                </div>
                <div style="background:#1a1a1a; border-radius:2px; height:8px;">
                    <div style="width:{abuse_val}%; background:{bar_color};
                                height:8px; border-radius:2px;"></div>
                </div>
            </div>
            """, unsafe_allow_html=True)
            c1, c2 = st.columns(2)
            with c1:
                st.metric("Confidence Score", f"{abuse[1]}/100")
            with c2:
                st.metric("Total Reports", abuse[2])
            st.caption(f"Cached on: {abuse[3]}")
        else:
            st.info("No AbuseIPDB data available")

    with col_vt:
        st.markdown('<div class="section-title">VirusTotal</div>', unsafe_allow_html=True)
        if vt:
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Malicious", vt[1])
            c2.metric("Suspicious", vt[2])
            c3.metric("Harmless", vt[3])
            c4.metric("Undetected", vt[4])
            st.metric("Reputation Score", vt[5])
            st.caption(f"Cached on: {vt[6]}")
        else:
            st.info("No VirusTotal data available")

    st.markdown('<hr class="divider">', unsafe_allow_html=True)

    # ── Vendor Detection Chart (Plotly) ───────────────────────────────────────
    if vt:
        st.markdown('<div class="section-title">Vendor Detection Breakdown</div>',
                    unsafe_allow_html=True)

        categories = ["Malicious", "Suspicious", "Undetected", "Harmless"]
        values     = [vt[1],       vt[2],        vt[4],        vt[3]]
        colors     = ["#c0392b",   "#d4a017",    "#555555",    "#27ae60"]

        fig = go.Figure(go.Bar(
            x=categories,
            y=values,
            marker_color=colors,
            text=values,
            textposition="outside",
            textfont=dict(color="#aaa", size=12),
        ))

        fig.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#888", size=11),
            height=260,
            margin=dict(l=0, r=0, t=10, b=10),
            xaxis=dict(
                showgrid=False,
                tickfont=dict(color="#888", size=11),
                linecolor="#222",
            ),
            yaxis=dict(
                showgrid=True,
                gridcolor="#1e1e1e",
                tickfont=dict(color="#555"),
                zeroline=False,
            ),
            showlegend=False,
        )

        st.plotly_chart(fig, use_container_width=True)
        st.markdown('<hr class="divider">', unsafe_allow_html=True)

    # ── InternetDB ────────────────────────────────────────────────────────────
    st.markdown('<div class="section-title">Shodan InternetDB — Surface Exposure</div>',
                unsafe_allow_html=True)
    if internetdb:
        ports_raw    = internetdb[1]
        hostnames_raw = internetdb[2]
        cpes_raw     = internetdb[3]
        vulns_raw    = internetdb[4]

        col_ports, col_host, col_cpe = st.columns(3)

        with col_ports:
            st.markdown("**Open Ports**")
            if ports_raw:
                tags = "".join(f'<span class="tag tag-port">{p.strip()}</span>'
                               for p in ports_raw.split(","))
                st.markdown(tags, unsafe_allow_html=True)
            else:
                st.caption("None detected")

        with col_host:
            st.markdown("**Hostnames**")
            if hostnames_raw:
                for h in hostnames_raw.split(","):
                    st.caption(h.strip())
            else:
                st.caption("None detected")

        with col_cpe:
            st.markdown("**Software (CPEs)**")
            if cpes_raw:
                tags = "".join(
                    f'<span class="tag tag-cpe">{c.split(":")[-1].upper()}</span>'
                    for c in cpes_raw.split(",") if c.strip()
                )
                st.markdown(tags, unsafe_allow_html=True)
            else:
                st.caption("None detected")

        st.markdown("<div style='margin-top:1rem;'>", unsafe_allow_html=True)
        if vulns_raw:
            tags = "".join(f'<span class="tag tag-vuln">{v.strip()}</span>'
                           for v in vulns_raw.split(","))
            st.markdown(f"**Vulnerabilities** — {tags}", unsafe_allow_html=True)
        else:
            st.caption("No known vulnerabilities detected")
        st.markdown("</div>", unsafe_allow_html=True)

    else:
        st.info("No InternetDB data available")

    st.markdown('<hr class="divider">', unsafe_allow_html=True)

    # ── SOC Copilot ───────────────────────────────────────────────────────────
    st.markdown('<div class="section-title">SOC Copilot Analysis</div>', unsafe_allow_html=True)

    if any([abuse, vt, ipinfo, internetdb]):
        prompt = prompt = f"""You are a SOC analyst writing a brief for a security team. Assess this IP in 2-3 sentences.

IP data:
- Abuse confidence score: {abuse[1] if abuse else 'no data'}/100
  (0 = clean, 100 = definitely malicious)
- Total abuse reports: {abuse[2] if abuse else 'no data'}
  (high report count only matters if abuse score is also high)
- Malicious vendor detections: {vt[1] if vt else 'no data'} out of ~90 vendors
  (0 = no vendors flagged it = good)
- Reputation score: {vt[5] if vt else 'no data'}
  (positive = good reputation, negative = bad reputation)
- Hosting org: {ipinfo[2] if ipinfo else 'no data'} in {ipinfo[4] if ipinfo else 'no data'}
- Open ports: {internetdb[1] if internetdb else 'no data'}

For this IP: abuse score is {abuse[1] if abuse else 'no data'}/100, malicious detections is {vt[1] if vt else 'no data'}, reputation is {vt[5] if vt else 'no data'}.

Rules:
- Do not just repeat numbers — interpret what they mean together
- Do not speculate about specific attack types
- Do not comment on common ports (22, 80, 443) as threat indicators
- Ports are comma-separated individual values — do not combine them into one number
- The rule-based risk engine has already assessed this IP as: {label_text}
- Your narrative must be consistent with that verdict
- End with exactly one of these three words as your final line: "Recommendation: Block" or "Recommendation: Monitor" or "Recommendation: Allow" """

        with st.spinner("Running analysis..."):
            try:
                import ollama
                response = ollama.chat(
                    model='llama3.2:3b',
                    messages=[{'role': 'user', 'content': prompt}]
                )
                summary = response['message']['content']
                sentences = summary.split('. ')
                short_summary = '. '.join(sentences[:3]) + '.'
                st.markdown(f"""
                <div style="background:#111; border:1px solid #1e1e1e;
                            border-left:3px solid #444; padding:1rem 1.25rem;
                            border-radius:4px; font-size:0.9rem;
                            color:#ccc; line-height:1.6;">
                    {short_summary}
                </div>
                """, unsafe_allow_html=True)
            except Exception as e:
                st.error(f"AI analysis unavailable: {e}")
    else:
        st.info("No data available for analysis")

    st.markdown('<hr class="divider">', unsafe_allow_html=True)
    st.caption(f"Report generated {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} "
               f"— data sourced from local cache")

    conn.close()

elif analyze and not ip:
    st.warning("Please enter an IP address.")