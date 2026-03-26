import sys
from datetime import datetime
from pathlib import Path

import streamlit as st

# Add parent directory to path for module imports
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:
    from agents.orchestrator import Orchestrator
except ModuleNotFoundError:
    st.error("Failed to import Orchestrator. Check module paths.")
    st.stop()


def main():
    st.set_page_config(page_title="Cyber-Defense Triage", layout="wide")
    st.title("Cyber-Defense Triage First Responder")

    # Sidebar: Log entries input
    with st.sidebar:
        st.header("Log Entries")
        sample_logs = [
            "2026-03-25T10:10:00Z src=203.0.113.50 dst_ip=10.0.0.4 port=22 failed login user=admin",
            "2026-03-25T10:11:05Z src=203.0.113.50 dst_ip=10.0.0.4 port=22 failed login user=root",
            "2026-03-25T10:12:20Z src=203.0.113.50 dst_ip=10.0.0.8 port=445 failed login user=svc_backup",
            "2026-03-25T10:13:10Z src=203.0.113.50 dst_ip=10.0.0.8 port=3389 successful login user=it_admin",
            "2026-03-25T10:14:45Z src=198.51.100.7 dst_ip=10.0.0.12 port=443 successful login user=webapp",
        ]
        logs_text = st.text_area(
            "Enter log entries (one per line):",
            value="\n".join(sample_logs),
            height=200,
        )
        log_entries = [line.strip() for line in logs_text.split("\n") if line.strip()]

    # Main area: Alert form
    st.header("Alert Information")
    col1, col2 = st.columns(2)

    with col1:
        alert_id = st.text_input("Alert ID", value="ALERT-2026-001")
        source_ip = st.text_input("Source IP", value="203.0.113.50")

    with col2:
        event_type = st.selectbox(
            "Event Type",
            options=[
                "brute_force_attempt",
                "port_scan",
                "malware_detected",
                "suspicious_outbound",
                "privilege_escalation",
            ],
            index=0,
        )
        timestamp = st.text_input(
            "Timestamp",
            value=datetime.now().isoformat(),
        )

    description = st.text_area(
        "Alert Description",
        value="multiple failed SSH login attempts from external IP",
        height=100,
    )

    # Run Triage button
    if st.button("Run Triage", type="primary"):
        if not log_entries:
            st.error("Please provide at least one log entry.")
        elif not alert_id.strip():
            st.error("Alert ID is required.")
        elif not source_ip.strip():
            st.error("Source IP is required.")
        elif not description.strip():
            st.error("Description is required.")
        else:
            with st.spinner("Running triage analysis..."):
                try:
                    # Initialize orchestrator with log entries
                    orchestrator = Orchestrator(log_entries)

                    # Prepare alert data
                    alert = {
                        "id": alert_id.strip(),
                        "source_ip": source_ip.strip(),
                        "event_type": event_type,
                        "description": description.strip(),
                        "timestamp": timestamp.strip(),
                    }

                    # Run triage
                    report = orchestrator.triage(alert)

                    # Display result
                    st.success("✓ Triage analysis completed successfully!")
                    st.markdown("---")
                    st.subheader("Final Triage Report")
                    st.markdown(report)

                except Exception as error:
                    st.error(f"Triage analysis failed: {str(error)}")
                    st.write("Please check your inputs and try again.")


if __name__ == "__main__":
    main()
