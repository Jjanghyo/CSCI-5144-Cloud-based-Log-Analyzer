"""Plug into the team's existing Streamlit Validation and Threats views."""
import json,os
from pathlib import Path
from .core import detect,load_rules
from .team_adapter import auth_record

def validation_page():
    import streamlit as st
    path=Path('lsa_runs/validation_summary.json')
    st.subheader('Public log validation')
    if not path.exists():
        st.info('Run the ingestion experiment first, or copy its summary to this machine.');return
    data=json.loads(path.read_text(encoding='utf-8'))
    st.caption('Latest local ingestion experiment summary; not a count over all S3 objects.')
    for col,k in zip(st.columns(4),['raw','valid','invalid','unsupported']):col.metric(k.title(),data[k])
    st.json(data)

def threats_page(df):
    import streamlit as st
    import pandas as pd
    st.subheader('Configurable threat detection')
    st.caption('Batch analysis of selected stored logs. Alerts are suspicious patterns, not confirmed attacks.')
    sources=sorted(df['source_file'].dropna().unique()) if 'source_file' in df else []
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
            rule['severity']=cols[3].selectbox('Severity',['low','medium','high'],index=['low','medium','high'].index(rule['severity']),key=name+'severity')
        run=st.form_submit_button('Analyze selected logs')
    if run:
        rows=[r for raw in df.astype(object).where(pd.notna(df),None).to_dict('records') if (r:=auth_record(raw)) is not None]
        alerts,_=detect(rows,rules);st.session_state['lsa_result']=(alerts,len(rows),rules,selected if sources else 'all')
    if 'lsa_result' in st.session_state:
        alerts,n,used,analyzed=st.session_state['lsa_result']; st.caption(f'Last analysis: {n:,} validated events from {analyzed}. Re-run after changing selection or rules.')
        st.metric('Detected patterns',len(alerts)); high=sum(a['severity']=='high' for a in alerts)
        if high:st.warning(f'{high} high-severity alerts')
        if alerts:
            st.bar_chart(pd.Series([a['severity'] for a in alerts]).value_counts());st.dataframe(pd.DataFrame(alerts),use_container_width=True)
        else:st.info('No matching suspicious patterns in last analysis.')
        st.download_button('Download threat results',data=''.join(json.dumps(a)+'\n' for a in alerts),file_name='detected_threats.jsonl')
        st.download_button('Download used rule configuration',data=json.dumps(used,indent=2),file_name='threat_rules.json')
