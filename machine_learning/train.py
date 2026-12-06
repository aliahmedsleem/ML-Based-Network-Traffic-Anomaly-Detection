"""Train experimental offline baselines; never publish as live-ready models."""
import argparse
import json
from pathlib import Path
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix, average_precision_score
from xgboost import XGBClassifier
from prepare import FEATURES, SCHEMA_VERSION

def train(source, output):
    data = pd.read_csv(source)
    if 'feature_schema' not in data or not data.feature_schema.eq(SCHEMA_VERSION).all():
        raise ValueError('Prepared data schema mismatch')
    if data.source_group.nunique() < 2:
        raise ValueError("At least two source files are required for grouped evaluation")
    split = GroupShuffleSplit(n_splits=1, test_size=.3, random_state=42)
    a, b = next(split.split(data, groups=data.source_group))
    x, y = data[FEATURES], data.label
    xt, xv, yt, yv = x.iloc[a], x.iloc[b], y.iloc[a], y.iloc[b]
    if yt.nunique() != 2 or yv.nunique() != 2:
        raise ValueError("Grouped split lacks both classes; inspect dataset coverage")
    models = {
        "random_forest": RandomForestClassifier(n_estimators=150, max_depth=18, class_weight="balanced_subsample", n_jobs=4, random_state=42),
        "xgboost": XGBClassifier(n_estimators=150, max_depth=6, tree_method="hist", n_jobs=4, random_state=42, scale_pos_weight=float((yt==0).sum()/(yt==1).sum())),
        "isolation_forest": IsolationForest(n_estimators=100, contamination="auto", n_jobs=4, random_state=42),
    }
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    metrics = {}
    for name, model in models.items():
        if name == "isolation_forest":
            model.fit(xt.loc[yt==0])
            score = -model.decision_function(xv)
            pred = (model.predict(xv)==-1).astype(int)
        else:
            model.fit(xt, yt)
            score = model.predict_proba(xv)[:,1]
            pred = (score>=.5).astype(int)
        tn, fp, fn, tp = confusion_matrix(yv, pred, labels=[0,1]).ravel()
        metrics[name] = dict(precision=precision_score(yv,pred,zero_division=0), recall=recall_score(yv,pred,zero_division=0), f1=f1_score(yv,pred,zero_division=0), average_precision=average_precision_score(yv,score), false_positive_rate=float(fp/max(1,fp+tn)), confusion_matrix=[[int(tn),int(fp)],[int(fn),int(tp)]])
        joblib.dump(model, output / (name+".joblib"))
    report = dict(feature_schema=SCHEMA_VERSION, features=FEATURES, live_ready=False, evaluation="grouped holdout", train_rows=len(a), evaluation_rows=len(b), train_groups=sorted(data.iloc[a].source_group.unique()), evaluation_groups=sorted(data.iloc[b].source_group.unique()), models=metrics)
    (output/"metrics.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(json.dumps(report,indent=2))

if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--source",required=True)
    p.add_argument("--output",required=True)
    args=p.parse_args()
    train(args.source,args.output)
