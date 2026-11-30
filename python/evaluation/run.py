"""Offline paired evaluation; synthetic results are not real-world accuracy."""
import argparse,csv,hashlib,json,re,time
from pathlib import Path
from email.message import EmailMessage
from collections import Counter
from security.email_parser import parse_eml,parse_text,load_eml
from security.triage import triage
ROOT=Path(__file__).resolve().parents[2]
BASE=ROOT/'data/evaluation'
def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def keys(s):
    s=' '.join(s.casefold().split())
    return digest(s),digest(re.sub(r'\d+','<n>',re.sub(r'https?://\S+|[\w.+-]+@[\w.-]+','<masked>',s)))
def write(path,rows,fields):
    with path.open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(rows)
def scenarios():
    for i,body in enumerate(['Your statement is available.','Please review your account.','Your receipt is ready.','A document is available.','Your delivery update is ready.','Your schedule has changed.','Please review this notification.','Your subscription has renewed.']):
        for kind in ('ordinary','identity','hidden_link','attachment','combined'):
            m=EmailMessage(); m['Subject']='Controlled notification'; m['From']='notice@example.com' if kind not in ('identity','combined') else '"example.com" <notice@other.net>'
            m.set_content(body)
            if kind in ('hidden_link','combined'): m.add_alternative('<p>'+body+'</p><a href="https://other.net">https://example.com</a>',subtype='html')
            if kind=='attachment': m.add_attachment(b'harmless fixture',maintype='application',subtype='octet-stream',filename='receipt.pdf.exe')
            yield f's{i:02d}_{kind}',kind,parse_eml(m.as_bytes())
def audit(targets):
    wanted={k for e in targets for k in keys(e['body'])}; hits=set(); scanned=[]
    paths=[ROOT/'data/Balanced_Dataset.csv',ROOT/'data/v3_splits/train.csv',ROOT/'data/v6/processed/train.csv',ROOT/'data/v7/processed/training_candidates.csv',ROOT/'data/augmentation/modern_emails.csv',ROOT/'data/augmentation/raw/real_legitimate.csv',ROOT/'data/external_validation/Phishing_validation_emails_v3.csv',ROOT/'data/v7/holdout/temporal_holdout.csv']
    for p in paths:
        if not p.exists(): continue
        with p.open(encoding='utf-8-sig',newline='') as f:
            reader=csv.DictReader(f); col=next((c for c in ('body','Email Text','text') if c in (reader.fieldnames or [])),None)
            if not col: continue
            n=0
            for row in reader:
                hits.update(wanted.intersection(keys(row.get(col) or ''))); n+=1
            scanned.append({'file':str(p.relative_to(ROOT)),'rows':n})
    return hits,scanned

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--real',action='store_true'); ap.add_argument('--no-ml',action='store_true'); args=ap.parse_args()
    for d in ('processed','reports'): (BASE/d).mkdir(parents=True,exist_ok=True)
    records=list(scenarios()); errors=Counter(); scanned=[]; hits=set()
    if args.real:
        real=[]; seen=set()
        for label in ('phishing','legitimate'):
            for p in sorted((BASE/'raw'/label).rglob('*.eml')):
                try:
                    e=load_eml(p); k=keys(e['body'])[0]
                    if not e['body'].strip(): errors['empty_body']+=1; continue
                    if k in seen: errors['duplicate_body']+=1; continue
                    seen.add(k); real.append((f'r{len(real):05d}',label,e))
                except (ValueError,OSError,UnicodeError,RecursionError): errors['parse_error']+=1
        hits,scanned=audit([e for _,_,e in real]); records.extend(real)
    rows=[]
    for ident,kind,e in records:
        cohort='controlled' if ident.startswith('s') else 'real_pilot'
        overlap=cohort=='real_pilot' and bool(set(keys(e['body'])) & hits)
        for mode,email in [('body',parse_text(e['body'])),('full',e)]:
            t=time.perf_counter(); r=triage(email,False); ms=(time.perf_counter()-t)*1000
            m=triage(email,not args.no_ml); assert m['assessment']==r['assessment']
            models=m['content_analysis'].get('models',[])
            row=dict(id=ident,cohort=cohort,category=kind,mode=mode,overlap=overlap,assessment=r['assessment'],alert=int(r['assessment']!='INSUFFICIENT_EVIDENCE'),findings=len(r['findings']),codes=';'.join(sorted({f['code'] for f in r['findings']})),sender_present=int(bool(email['from'])),attachments=len(email['attachments']),links=len(email['links']),rule_ms=round(ms,3),ml_status=m['content_analysis']['status'],v5b='',v7b='')
            for key,item in zip(('v5b','v7b'),models): row[key]=item.get('prediction','')
            rows.append(row)
    write(BASE/'processed/results.csv',rows,list(rows[0]))
    summary=[]
    for cohort in ('controlled','real_pilot'):
        for mode in ('body','full'):
            group=[r for r in rows if r['cohort']==cohort and r['mode']==mode and not r['overlap']]
            if not group: continue
            summary.append(dict(cohort=cohort,mode=mode,n=len(group),alerts=sum(r['alert'] for r in group),findings=sum(r['findings'] for r in group),mean_rule_ms=round(sum(r['rule_ms'] for r in group)/len(group),3),ml_available=sum(r['ml_status']=='ok' for r in group)))
    write(BASE/'reports/paired_summary.csv',summary,list(summary[0]))
    metrics=[]
    for mode in ('body','full'):
        for method in ('alert','v5b','v7b'):
            g=[r for r in rows if r['cohort']=='real_pilot' and r['mode']==mode and not r['overlap'] and r[method]!='']
            if not g: continue
            c=Counter((r['category']=='phishing',r[method] in (1,'phishing_like')) for r in g); tp,fp,tn,fn=c[True,True],c[False,True],c[False,False],c[True,False]
            div=lambda a,b: a/b if b else None
            metrics.append(dict(mode=mode,method=method,n=len(g),tp=tp,fp=fp,tn=tn,fn=fn,precision=div(tp,tp+fp),recall=div(tp,tp+fn),f1=div(2*tp,2*tp+fp+fn),fpr=div(fp,fp+tn)))
    write(BASE/'reports/pilot_metrics.csv',metrics,['mode','method','n','tp','fp','tn','fn','precision','recall','f1','fpr'])
    (BASE/'reports/evaluation_notes.json').write_text(json.dumps({'source_commit':'799bae3','synthetic_count':40,'real_requested':args.real,'overlap_sources':scanned,'errors':dict(errors),'excluded_overlap':sum(r['overlap'] for r in rows)//2,'limitations':['Controlled fixtures are not detection accuracy.','Real folder labels are user supplied and unverified.','Overlap audit is partial, not semantic or source-level independence.','Body is parser-extracted text, including HTML visible text.','ML does not affect assessment.','Rule timing excludes parsing and ML.']},indent=2))
    print(json.dumps(summary,indent=2)); print('ML assessment invariance passed for',len(rows),'analyses')
if __name__=='__main__': main()
