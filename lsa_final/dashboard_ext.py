"""Plug into the team's existing Streamlit Validation and Threats views."""
import json,os
from pathlib import Path
from .core import detect,load_rules
from .team_adapter import auth_record

def validation_page(quarantine):
    import streamlit as st
    import json
    import pandas as pd
    from pathlib import Path

    st.subheader("Public Log Validation")
    # Display actual quarantined records from S3.
    if quarantine is not None and not quarantine.empty:
        st.metric(
            "Quarantined Records",
            len(quarantine)
        )
        st.dataframe(
            quarantine,
            use_container_width=True,
            hide_index=True
        )
        st.download_button(
            "Download Quarantine Logs",
            data=quarantine.to_json(
                orient="records",
                lines=True
            ),
            file_name="quarantine.jsonl"
        )
    else:
        st.info("No quarantined records found in S3.")
    # Display the latest local experiment summary.
    path = Path("lsa_runs/validation_summary.json")
    if path.exists():
        data = json.loads(
            path.read_text(encoding="utf-8")
        )
        st.subheader("Latest Ingestion Summary")
        st.caption(
            "Latest local ingestion experiment summary; "
            "not a count over all S3 objects."
        )
        columns = st.columns(4)
        for col, key in zip(
            columns,
            ["raw", "valid", "invalid", "unsupported"]
        ):
            col.metric(
                key.title(),
                data.get(key, 0)
            )
        st.json(data)
    else:
        st.info(
            "No local validation summary found. "
            "Run the ingestion experiment first."
        )

def threats_page(df, alerts=None):
    if alerts is not None and not alerts.empty:
        st.subheader("Previously Stored Alerts")
        st.caption(
            "Alerts previously saved to the S3 alerts/ prefix."
        )
        st.dataframe(
            alerts,
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No previously stored alerts found in S3.")

    import streamlit as st
    import pandas as pd
    st.subheader('Configurable threat detection')
    st.caption('Batch analysis of selected stored logs. Alerts are suspicious patterns, not confirmed attacks.')
    sources=sorted(df['source_file'].dropna().unique()) if 'source_file' in df else []
    severity_options = ["low", "medium", "high", "critical"]
    severity_filter = st.multiselect(
        "Severity",
        severity_options,
        default=["critical", "high", "medium", "low"]
    )
    if sources:
        groups=sorted({k.rsplit('/',1)[0] for k in sources})
        selected=st.selectbox('S3 object directory (avoid mixing repeated imports)',groups)
        df=df[df['source_file'].str.rsplit('/',n=1).str[0]==selected]
    rules=load_rules('config/threat_rules.json')
    with st.form('lsa_rules'):
        for name,rule in rules.items():
            st.markdown('**'+name.replace('_',' ').title()+'**')
            cols=st.columns(4)
            rule['enabled']=cols[0].checkbox('Enabled',value=rule['enabled'],key=name+'enabled')
            rule['threshold']=cols[1].number_input('Threshold',min_value=1,max_value=10000,value=rule['threshold'],step=1,key=name+'threshold')
            rule['window_seconds']=cols[2].number_input('Window (sec)',min_value=1,max_value=86400,value=rule['window_seconds'],step=1,key=name+'window')

            rule["severity"] = cols[3].selectbox(
                "Severity",
                severity_options,
                index=severity_options.index(rule["severity"]),
                key=f"{name}_severity"
            )
        run=st.form_submit_button('Analyze selected logs')
    if run:
        rows = [
            r
            for raw in df.astype(object).where(
                pd.notna(df),
                None
            ).to_dict("records")
            if (r := auth_record(raw)) is not None
        ]
        alerts, _ = detect(rows, rules)
        st.session_state["lsa_result"] = (
            alerts,
            len(rows),
            json.loads(json.dumps(rules)),
            selected if sources else "all"
        )
    if "lsa_result" in st.session_state:
        all_alerts, n, used, analyzed = (
            st.session_state["lsa_result"]
        )
        st.caption(
            f"Last analysis: {n:,} validated events "
            f"from {analyzed}. "
            "Re-run after changing selection or rules."
        )
        filtered_alerts = [
            alert
            for alert in all_alerts
            if alert["severity"] in severity_filter
        ]
        st.metric(
            "Detected Patterns",
            len(filtered_alerts)
        )
        severity_levels = [
            "critical",
            "high",
            "medium",
            "low"
        ]
        columns = st.columns(4)

        for col, severity in zip(
            columns,
            severity_levels
        ):
            count = sum(
                alert["severity"] == severity
                for alert in filtered_alerts
            )
            col.metric(
                severity.title(),
                count
            )
        if filtered_alerts:
            st.bar_chart(
                pd.Series(
                    [
                        alert["severity"]
                        for alert in filtered_alerts
                    ]
                ).value_counts()
            )
            st.dataframe(
                pd.DataFrame(filtered_alerts),
                use_container_width=True
            )
        else:
            st.info(
                "No matching suspicious patterns "
                "in the last analysis."
            )
        st.download_button(
            "Download Threat Results",
            data="".join(
                json.dumps(alert) + "\n"
                for alert in filtered_alerts
            ),
            file_name="detected_threats.jsonl"
        )
        st.download_button(
            "Download Used Rule Configuration",
            data=json.dumps(used, indent=2),
            file_name="threat_rules.json"
        )
    