"""Apply only small, explicit edits to the known original dashboard.py."""
from pathlib import Path
p=Path('dashboard.py'); text=p.read_text(encoding='utf-8')
changes={
 'Prefix="raw-logs/"':'Prefix=os.getenv("LSA_LOG_PREFIX", "raw-logs/")',
 'col4.metric("Invalid Logs", 0)':'col4.metric("Invalid Logs", "See Validation")',
 'st.info("Validation details will be connected to the collector.")':'from lsa_final.dashboard_ext import validation_page\n    validation_page()',
 'st.info("Threat detection results will be connected here.")':'from lsa_final.dashboard_ext import threats_page\n    threats_page(df)',
}
for old,new in changes.items():
    if old in text:text=text.replace(old,new,1)
    elif new not in text:raise SystemExit('Original dashboard changed; no file written. Review manually: '+old)
compile(text,str(p),'exec');p.write_text(text,encoding='utf-8');print('Updated original dashboard; inspect git diff -- dashboard.py')
