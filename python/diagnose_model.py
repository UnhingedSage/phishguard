from pathlib import Path
import re
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, roc_auc_score

ROOT = Path(__file__).resolve().parent.parent
D = ROOT / 'data/v3_splits'
OUT = ROOT / 'data/augmentation/reports/diagnostics'
OUT.mkdir(parents=True, exist_ok=True)
model = joblib.load(ROOT / 'python/models/phishing_model_v5b.joblib')
vec = model.named_steps['tfidf']
analyzer = vec.build_analyzer()
vocab = vec.vocabulary_
threshold = .55
summaries, slices, quantiles, groups = [], [], [], []

def summarize(name, dimension, value, frame):
    tn, fp, fn, tp = confusion_matrix(frame.label, frame.pred, labels=[0,1]).ravel()
    return dict(dataset=name, dimension=dimension, value=str(value), n=len(frame), phishing=int(fn+tp), accuracy=(tn+tp)/len(frame), fpr=fp/(fp+tn) if fp+tn else np.nan, fnr=fn/(fn+tp) if fn+tp else np.nan, fp=fp, fn=fn)

for name in ['train','validation','test']:
    path = D / (name+'.csv')
    if name=='validation' and not path.exists(): path=D/'val.csv'
    df=pd.read_csv(path)
    if df.body.isna().any() or not df.label.isin([0,1]).all(): raise ValueError(f'Invalid data in {name}')
    print(f'Analyzing {name}: {len(df):,} emails', flush=True)
    records=[]
    for start in range(0,len(df),2000):
        batch=df.iloc[start:start+2000]
        X=vec.transform(batch.body)
        scores=model.named_steps['classifier'].predict_proba(X)[:,list(model.classes_).index(1)]
        for body,label,score,nnz in zip(batch.body,batch.label,scores,X.getnnz(axis=1)):
            terms=analyzer(body)
            coverage=sum(t in vocab for t in terms)/len(terms) if terms else 0
            prefix=' '.join(body.casefold().split())[:100]
            records.append((label,score,int(score>=threshold),len(body.split()),coverage,nnz,bool(re.search(r'https?://|www\.',body,re.I)),prefix))
    f=pd.DataFrame(records,columns=['label','score','pred','words','coverage','nnz','url','prefix'])
    summaries.append(dict(dataset=name,n=len(f),phishing_share=f.label.mean(),median_words=f.words.median(),mean_coverage=f.coverage.mean(),median_nnz=f.nnz.median(),zero_features=int((f.nnz==0).sum()),url_share=f.url.mean(),auc=roc_auc_score(f.label,f.score),prefix_groups=f.prefix.nunique(),largest_prefix_group=f.prefix.value_counts().max()))
    for dimension, values in [('all',pd.Series('all',index=f.index)),('length',pd.cut(f.words,[-1,25,50,100,250,1000,np.inf])),('coverage',pd.cut(f.coverage,[-.01,.25,.5,.75,.9,1])),('features',pd.cut(f.nnz,[-1,0,10,50,100,500,np.inf])),('url',f.url)]:
        for value, part in f.groupby(values,observed=True): slices.append(summarize(name,dimension,value,part))
    f['outcome']=np.select([(f.label==1)&(f.pred==0),(f.label==0)&(f.pred==1),(f.label==1)&(f.pred==1)],['FN','FP','TP'],default='TN')
    for outcome,part in f.groupby('outcome'):
        quantiles.append(dict(dataset=name,outcome=outcome,n=len(part),score_p10=part.score.quantile(.1),score_median=part.score.median(),score_p90=part.score.quantile(.9),median_words=part.words.median(),mean_coverage=part.coverage.mean(),median_nnz=part.nnz.median(),url_share=part.url.mean()))
    g=f.assign(fn=(f.outcome=='FN').astype(int)).groupby('prefix').agg(n=('label','size'),phishing=('label','sum'),fn=('fn','sum')).sort_values('fn',ascending=False)
    # Never export email text or prefixes.
    groups.append(dict(dataset=name,groups_with_fn=int((g.fn>0).sum()),total_fn=int(g.fn.sum()),top_10_group_fn=int(g.fn.head(10).sum()),top_50_group_fn=int(g.fn.head(50).sum())))
for filename, rows in [('distribution',summaries),('slices',slices),('outcomes',quantiles),('group_concentration',groups)]:
    table=pd.DataFrame(rows)
    table.to_csv(OUT/(filename+'.csv'),index=False)
    print('\n==== '+filename.upper()+' ====')
    print(table.to_string(index=False,float_format=lambda x:f'{x:.4f}'))
print('\nReports:',OUT)
