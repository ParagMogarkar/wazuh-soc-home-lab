"""Offline Wazuh alert export analysis. No network access or host changes."""
import argparse
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path


def read_alerts(path):
    text = Path(path).read_text(encoding='utf-8-sig')
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    if isinstance(obj, list):
        return obj
    if 'hits' in obj:
        return obj['hits']['hits']
    return [obj]


def normalize(record):
    a = record.get('_source', record)
    data = a.get('data', {})
    win = data.get('win', {})
    system, details = win.get('system', {}), win.get('eventdata', {})
    agent = a.get('agent', {})
    dt = datetime.fromisoformat(a['timestamp'].replace('Z', '+00:00'))
    if dt.tzinfo is None:
        raise ValueError('Timestamp must include timezone')
    event_id = str(system.get('eventID', ''))
    channel = system.get('channel', '')
    fim = a.get('syscheck', {})
    kind = 'other'
    if channel == 'Security':
        kind = {'4625':'login_failure','4624':'login_success','4720':'account_created','1102':'audit_cleared'}.get(event_id,'other')
    elif channel == 'Microsoft-Windows-Sysmon/Operational' and event_id == '1':
        if re.search(r'(?:^|[\\/])(?:powershell|pwsh)\.exe$', details.get('image',''), re.I):
            kind = 'powershell_process'
    if fim.get('event') in ('added','modified','deleted') and fim.get('path'):
        kind = 'file_' + fim['event']
    eid = a.get('id') or record.get('_id')
    if not eid:
        raise ValueError('Alert id is required for evidence tracking')
    return dict(id=str(eid),time=dt.astimezone(timezone.utc),kind=kind,
                agent=str(agent.get('id','')),host=agent.get('name',''),
                account=details.get('targetUserName',''),domain=details.get('targetDomainName',''),
                ip=details.get('ipAddress',''),path=fim.get('path',''),
                command=details.get('commandLine',''), event_id=event_id)


def detect(records, threshold=5, window_minutes=5):
    if threshold < 2 or window_minutes <= 0:
        raise ValueError('Invalid threshold or window')
    events = {e['id']:e for e in map(normalize, records)}
    failures, latched = defaultdict(list), set()
    alerts = []
    def emit(rule, severity, e, evidence, mitre=None):
        alerts.append(dict(rule=rule,severity=severity,agent=e['agent'],host=e['host'],
            account=e['account'],source_ip=e['ip'],path=e['path'],time=e['time'].isoformat(),
            evidence=[x['id'] for x in evidence],mitre_hypothesis=mitre))
    for e in sorted(events.values(), key=lambda x:x['time']):
        key = (e['agent'],e['domain'].casefold(),e['account'].casefold(),e['ip'])
        if e['kind'] in ('login_failure','login_success'):
            # Unknown source/account cannot support reliable same-source correlation.
            if not e['agent'] or e['ip'] in ('','-') or e['account'] in ('','-'):
                continue
            f = failures[key] = [x for x in failures[key] if e['time']-x['time'] <= timedelta(minutes=window_minutes)]
            if len(f)<threshold:
                latched.discard(key)
            if e['kind']=='login_failure':
                f.append(e)
                if len(f)>=threshold and key not in latched:
                    emit('AUTH-01','medium',e,f,'T1110');latched.add(key)
            else:
                if len(f)>=threshold:
                    emit('AUTH-02','high',e,f+[e],'T1110 / T1078')
                failures[key]=[];latched.discard(key)
        elif e['kind']=='powershell_process':
            emit('PROC-01','info',e,[e],'T1059.001')
        elif e['kind']=='account_created':
            emit('ACCT-01','medium',e,[e],'T1136')
        elif e['kind'].startswith('file_'):
            emit('FIM-'+e['kind'][5:].upper(),'info',e,[e])
        elif e['kind']=='audit_cleared':
            emit('AUDIT-01','high',e,[e],'T1070.001')
    return alerts


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input',type=Path)
    parser.add_argument('--out',type=Path,default=Path('local-output/alerts.json'))
    args=parser.parse_args()
    records=read_alerts(args.input)
    result=detect(records)
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(f'Analyzed {len(records)} records; {len(result)} findings -> {args.out}')

if __name__=='__main__':
    main()
