from pathlib import Path
import pandas as pd
import numpy as np
import joblib
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, accuracy_score

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data'
MODELS = ROOT / 'python/models'
REPORTS = DATA / 'augmentation/reports'
REPORTS.mkdir(parents=True, exist_ok=True)

def normalize(s):
    return ' '.join(str(s).casefold().split())

def load(path, body='body', label='label'):
    df = pd.read_csv(path).rename(columns={body:'body',label:'label'})
    df = df.dropna(subset=['body','label']).copy()
    df['body'] = df.body.astype(str)
    df['label'] = pd.to_numeric(df.label, errors='raise').astype(int)
    assert df.label.isin([0,1]).all(), f'Invalid labels: {path.name}'
    df['key'] = df.body.map(normalize)
    return df[df.key.ne('')].copy()

train = load(DATA/'v3_splits/train.csv')
val_path = next(p for p in [DATA/'v3_splits/validation.csv',DATA/'v3_splits/val.csv'] if p.exists())
val = load(val_path)
ext = pd.read_csv(DATA/'external_validation/Phishing_validation_emails_v3.csv')
ext['body'] = ext['Email Text']
ext['label'] = ext['Email Type'].map({'Safe Email':0,'Phishing Email':1})
assert ext.label.notna().all()
ext['key'] = ext.body.map(normalize)
meta = pd.read_csv(DATA/'external_validation/phishing_v3_metadata.csv')
ext['record_id'] = np.arange(1,len(ext)+1)
ext = ext.merge(meta,on='record_id',validate='one_to_one')
assert len(ext)==2000 and ext['Email Type'].eq(ext.email_type).all()
# Use only explicitly eligible augmentation sources.
syn = load(DATA/'augmentation/modern_emails.csv')
syn = syn[syn.source.eq('synthetic')]
real = load(DATA/'augmentation/raw/real_legitimate.csv')
real = real[real.source.eq('real_anonymized') & real.label.eq(0)]
aug = pd.concat([syn,real],ignore_index=True)
# Reject conflicting labels and exact normalized overlaps. The held-out test is not read.
conflicts = aug.groupby('key').label.nunique()
blocked = set(train.key)|set(val.key)|set(ext.key)|set(conflicts[conflicts>1].index)
aug = aug[~aug.key.isin(blocked)].drop_duplicates('key').copy()
print('Eligible augmentation:',len(aug))
print(aug.groupby(['source','label']).size().to_string())
if aug.empty: raise SystemExit('No eligible augmentation data.')
print('Exact overlap checks passed against training and development data; held-out overlap not checked.')

def weights(df):
    n = df.body.str.split().str.len()
    return np.where((df.label==0)&(n<=25),3.,np.where((df.label==0)&(n<=50),1.5,1.))

def fit(name, extra, multiplier):
    df = pd.concat([train,extra],ignore_index=True)
    w = weights(df)
    w[len(train):] *= multiplier
    model = Pipeline([('tfidf',TfidfVectorizer(lowercase=True,ngram_range=(1,2),max_features=100000,min_df=2,sublinear_tf=True)),('classifier',LogisticRegression(max_iter=1000,class_weight='balanced',random_state=42))])
    print(f'Training {name}: {len(df)} rows, augmentation multiplier {multiplier}',flush=True)
    model.fit(df.body,df.label,classifier__sample_weight=w)
    joblib.dump(model,MODELS/f'phishing_model_{name.lower()}.joblib')
    return model

models = {'V4':joblib.load(MODELS/'phishing_model_v4.joblib')}
models['V5A'] = fit('V5A',aug,1.)
models['V5B'] = fit('V5B',aug,10.)
rows=[]
for name,model in models.items():
    for dataset,df in [('internal',val),('external',ext),('original',ext[ext.source_category.eq('original_v1')])]:
        scores=model.predict_proba(df.body)[:,list(model.classes_).index(1)]
        for threshold in [.50,.55,.60,.65,.70]:
            pred=(scores>=threshold).astype(int)
            tn,fp,fn,tp=confusion_matrix(df.label,pred,labels=[0,1]).ravel()
            rows.append(dict(model=name,dataset=dataset,threshold=threshold,accuracy=accuracy_score(df.label,pred),precision=precision_score(df.label,pred,zero_division=0),recall=recall_score(df.label,pred),f1=f1_score(df.label,pred),fpr=fp/(fp+tn),fnr=fn/(fn+tp),fp=fp,fn=fn))
results=pd.DataFrame(rows)
results.to_csv(REPORTS/'v5_comparison.csv',index=False)
print('\n===== COMPARISON AT 0.60 =====')
print(results[results.threshold.eq(.60)].to_string(index=False,float_format=lambda x:f'{x:.4f}'))
print('\n===== DEVELOPMENT CANDIDATES =====')
print(results[results.dataset.eq('external')].sort_values('f1',ascending=False).to_string(index=False,float_format=lambda x:f'{x:.4f}'))
print('\nReport:',REPORTS/'v5_comparison.csv')
