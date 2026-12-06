import {useEffect,useState} from 'react';
import {BrainCircuit} from 'lucide-react';
type Model={name:string;artifact_present:boolean;metrics:Record<string,unknown>|null};
export default function Models(){
 const [items,setItems]=useState<Model[]>([]),[state,setState]=useState('Loading model registry');
 useEffect(()=>{let active=true;fetch('/api/ml/models').then(r=>{if(!r.ok)throw Error();return r.json()}).then(d=>{if(active){setItems(d.items);setState('')}}).catch(()=>{if(active)setState('Model registry unavailable')});return()=>{active=false}},[]);
 return <div className="analysis-workspace"><section><h2>Model registry</h2><p className="subtitle">Experimental offline models. Live inference is not enabled.</p>{state&&<p role="status">{state}</p>}</section><div className="model-grid">{items.map(m=><section key={m.name}><BrainCircuit color="#43d5e7" size={28}/><h3>{m.name.replaceAll('_',' ')}</h3><p>{m.artifact_present?'Artifact present':'Artifact not found'}</p><p className="subtitle">Offline evaluation</p>{['precision','recall','f1','average_precision','false_positive_rate'].map(k=><div className="readiness" key={k}><span>{k.replaceAll('_',' ')}</span><strong>{typeof m.metrics?.[k]==='number'?((m.metrics[k] as number)*100).toFixed(2)+'%':'—'}</strong></div>)}</section>)}</div></div>
}
