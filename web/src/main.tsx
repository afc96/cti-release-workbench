import { Fragment, useRef, useState, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import { Benchmark } from './benchmark';
import '@fontsource/ibm-plex-sans/latin-400.css';
import '@fontsource/ibm-plex-sans/latin-500.css';
import '@fontsource/ibm-plex-sans/latin-600.css';
import '@fontsource/ibm-plex-mono/latin-400.css';
import '@fontsource/ibm-plex-mono/latin-500.css';
import './style.css';

type Finding = { record: number; path: string; kind: string; count: number; value: string | null };
type Source = { digest: string; count: number; types: Record<string, number>; inventory: Finding[] };
type Condition = 'C0' | 'C1' | 'C2' | 'C3';
type Preview = {
  id: string; digest: string; policy: string; rule: string;
  condition: Condition; purpose: Purpose; decision: Problem | null;
  repeatedTokens: number; collisions: number;
  changes: { record: number; path: string; candidate: string }[];
};
type Purpose = 'blocking' | 'correlation';
type Problem = { code: string; message: string };
const steps = ['Import', 'Purpose & preview', 'Evidence', 'Release'];
const representations: [Condition, string, string][] = [
  ['C0', 'Original', 'Private comparison.'],
  ['C1', 'Redact', 'Suppress matching values.'],
  ['C2', 'Mask / generalise', 'Keep a category or subnet.'],
  ['C3', 'Scoped token', 'Preserve equality inside this scope.'],
];

async function request(path: string, payload?: BodyInit): Promise<Response> {
  const response = await fetch(`/api/${path}`, {method: 'POST', body: payload});
  if (!response.ok) {
    throw await response.json().catch(() => ({code: 'LOCAL_ERROR', message: 'The local request failed.'}));
  }
  return response;
}

function Item({label, children}: {label: string; children: ReactNode}) {
  return <div className="detail"><dt>{label}</dt><dd>{children}</dd></div>;
}

function Status({tone, children}: {tone?: 'pass' | 'stop'; children: ReactNode}) {
  return <span className={`badge ${tone ?? ''}`}>{children}</span>;
}

function Panel({title, hint, wide, children}: {title: string; hint?: string; wide?: boolean; children: ReactNode}) {
  return <section className={`card ${wide ? 'wide' : ''}`}>
    <h2>{title}</h2>
    {hint && <p className="hint">{hint}</p>}
    {children}
  </section>;
}

function App() {
  const [step, setStep] = useState(0);
  const [furthest, setFurthest] = useState(0);
  const [source, setSource] = useState<Source>();
  const [sourceName, setSourceName] = useState('');
  const [synthetic, setSynthetic] = useState(false);
  const [purpose, setPurpose] = useState<Purpose>('blocking');
  const [recipient, setRecipient] = useState('');
  const [scope, setScope] = useState('');
  const [condition, setCondition] = useState<Condition>('C1');
  const [preview, setPreview] = useState<Preview>();
  const [originals, setOriginals] = useState<string[]>();
  const [approval, setApproval] = useState('');
  const [downloaded, setDownloaded] = useState(false);
  const [problem, setProblem] = useState<Problem>();
  const [withheld, setWithheld] = useState<Problem>();
  const [busy, setBusy] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const currentRequest = useRef(false);
  const committedRecipient = useRef('');
  const committedScope = useRef('');
  const blocked = preview?.decision ?? withheld;
  const purposeText = purpose === 'blocking' ? 'Blocking only' : 'Same-host correlation';

  function move(index: number) {
    setStep(index);
    setFurthest(current => Math.max(current, index));
    requestAnimationFrame(() => heading.current?.focus());
  }

  function clearCandidate() {
    setPreview(undefined);
    setApproval('');
    setOriginals(undefined);
    setDownloaded(false);
  }

  async function run(action: () => Promise<void>) {
    if (currentRequest.current) return;
    currentRequest.current = true;
    setBusy(true);
    setProblem(undefined);
    try {
      await action();
    } catch (error) {
      const failure = error as Partial<Problem>;
      setProblem({
        code: failure.code ?? 'LOCAL_ERROR',
        message: failure.code && failure.message ? failure.message : 'The local workbench could not complete this action. Try again.',
      });
    } finally {
      currentRequest.current = false;
      setBusy(false);
    }
  }

  function load(file?: File) {
    void run(async () => {
      setSource(undefined);
      clearCandidate();
      setWithheld(undefined);
      setFurthest(0);
      setStep(0);
      // Reset first so a refused or interrupted upload cannot retain an approval.
      await request('reset');
      const result = await request(file ? 'import' : 'sample', file);
      setSource(await result.json());
      setSynthetic(!file);
      setSourceName(file?.name ?? 'd01.json');
      setRecipient(file ? '' : 'Partner SOC (external)');
      setScope(file ? '' : 'D01');
      setCondition('C1');
      committedRecipient.current = '';
      committedScope.current = '';
      setPurpose('blocking');
    });
  }

  async function savePurpose(task: Purpose, name: string, releaseScope: string, strategy: Condition) {
    await request('purpose', JSON.stringify({purpose: task, recipient: name, scope: releaseScope, condition: strategy}));
    committedRecipient.current = name.trim().normalize('NFC');
    committedScope.current = releaseScope.trim().normalize('NFC');
  }

  function editContext(task: Purpose, strategy: Condition, reason: Problem) {
    void run(async () => {
      setPurpose(task);
      setCondition(strategy);
      try {
        await savePurpose(task, recipient, scope, strategy);
      } catch (error) {
        setPurpose(purpose);
        setCondition(condition);
        throw error;
      }
      clearCandidate();
      setWithheld(preview ? reason : undefined);
    });
  }

  function commitLabels() {
    if (!preview || (recipient.trim().normalize('NFC') === committedRecipient.current
      && scope.trim().normalize('NFC') === committedScope.current)) return;
    editContext(purpose, condition, {code: 'SCOPE_CHANGED', message: 'The recipient or scope changed. Generate a fresh candidate.'});
  }

  function generate() {
    void run(async () => {
      clearCandidate();
      await savePurpose(purpose, recipient, scope, condition);
      try {
        setPreview(await (await request('preview')).json());
        setWithheld(undefined);
      } catch (error) {
        setWithheld(error as Problem);
        setFurthest(3);
        throw error;
      }
    });
  }

  async function reviewAction(action: 'reveal' | 'approve' | 'export') {
    if (!preview) return;
    const response = await request(action, JSON.stringify({id: preview.id}));
    if (action === 'reveal') {
      setOriginals((await response.json()).originals);
    } else if (action === 'approve') {
      setApproval((await response.json()).digest);
    } else {
      const url = URL.createObjectURL(await response.blob());
      const download = document.createElement('a');
      download.href = url;
      download.download = 'approved-bundle.json';
      download.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      setDownloaded(true);
    }
  }

  return <>
    <header className="top">
      <strong>Release Workbench</strong>
      <span className="mono local">{location.host} · offline · local session</span>
      {source && <span className="mono context">{synthetic ? 'Case D01 · synthetic' : 'Local source bundle'}</span>}
    </header>
    <nav aria-label="Release steps" className="steps">
      {steps.map((label, index) => <button key={label} type="button" aria-current={step === index ? 'step' : undefined}
        disabled={busy || index > furthest}
        onClick={() => {setProblem(undefined); move(index);}}>
        <span className="mono step-number">0{index + 1}</span>{label}
      </button>)}
    </nav>
    <main>
      <h1 className="sr-only" tabIndex={-1} ref={heading}>{steps[step]}</h1>
      {problem && <div className="notice stop full" role="alert">{problem.message}</div>}
      {busy && <div role="status" className="sr-only">Processing locally</div>}
      {step === 0 && <>
        <Panel title="Source bundle" hint="Choose a local STIX 2.1 bundle or inspect the synthetic example.">
          <input type="file" ref={fileInput} accept=".json,application/json" hidden onChange={event => {
            const file = event.currentTarget.files?.[0];
            event.currentTarget.value = '';
            if (file) load(file);
          }}/>
          {source && <dl>
            <Item label="File"><span className="mono">{sourceName}</span></Item>
            <Item label="Digest"><span className="mono" title={source.digest}>sha256 {source.digest.slice(0, 8)}…{source.digest.slice(-6)}</span></Item>
            <Item label="Objects">{source.count} {source.count === 1 ? 'object' : 'objects'}</Item>
            <Item label="Object types">{Object.entries(source.types).map(([kind, count]) => `${count} ${kind}`).join(', ')}</Item>
            <Item label="STIX 2.1 profile"><Status tone="pass">supported</Status></Item>
            <Item label="Unsupported extensions">0</Item>
          </dl>}
          <div className="actions">
            <button disabled={busy} onClick={() => fileInput.current?.click()}>{source ? 'Choose another bundle' : 'Choose bundle'}</button>
            {source ? <button className="primary" disabled={busy} onClick={() => move(1)}>Continue to purpose</button>
              : <button className="primary" disabled={busy} onClick={() => load()}>Load synthetic case</button>}
          </div>
        </Panel>
        <Panel wide title="Field inventory" hint="Detector observations for this file.">
          {source ? <>
            <div className="table-scroll inventory" tabIndex={0} role="region" aria-label="Field inventory">
              <table><thead><tr>{['Record', 'Path', 'Class', 'Value', 'Seen'].map(name => <th key={name} scope="col">{name}</th>)}</tr></thead>
                <tbody>{source.inventory.map((row, index) => <tr key={index}>
                  <td>{row.record}</td><td>{row.path}</td><td>{row.kind}</td>
                  <td className="mono">{row.value ?? 'Hidden'}</td><td>{row.count} {row.count === 1 ? 'place' : 'places'}</td>
                </tr>)}</tbody></table>
            </div>
            <p className="notice">The development profile checks descriptions and supported observables for configured private values.</p>
          </> : <p className="notice">Import a bundle to inspect its fields.</p>}
        </Panel>
      </>}
      {step === 1 && <>
        <Panel title="Recipient and purpose" hint="Declare these before generating a candidate.">
          <form onSubmit={event => {event.preventDefault(); generate();}}>
            <label className="field-label" htmlFor="recipient">Recipient</label>
            <input className="recipient" id="recipient" value={recipient} required maxLength={100} disabled={busy}
              onChange={event => setRecipient(event.target.value)}
              onBlur={commitLabels}
            />
            <label className="field-label" htmlFor="scope">Release scope</label>
            <input className="recipient" id="scope" value={scope} required maxLength={100} disabled={busy}
              onChange={event => setScope(event.target.value)} onBlur={commitLabels}/>
            <fieldset><legend>Authorised task</legend>
              <label className="option"><input type="radio" name="purpose" checked={purpose === 'blocking'} disabled={busy}
                onChange={() => editContext('blocking', condition, {code: 'PURPOSE_CHANGED', message: 'Purpose changed. Generate and approve a fresh candidate.'})}/><span>Blocking only<small>Recipient needs the external domain.</small></span></label>
              <label className="option"><input type="radio" name="purpose" checked={purpose === 'correlation'} disabled={busy}
                onChange={() => editContext('correlation', condition, {code: 'PURPOSE_CHANGED', message: 'Purpose changed. Generate and approve a fresh candidate.'})}/><span>Same-host correlation<small>Recipient may link reports within this scope.</small></span></label>
            </fieldset>
            <fieldset className="representations"><legend>Representation</legend>
              {representations.map(([code, label, hint]) => <label className="option" key={code}>
                <input type="radio" name="condition" checked={condition === code} disabled={busy}
                  onChange={() => editContext(purpose, code, {code: 'CONDITION_CHANGED', message: 'Condition changed. Generate and approve a fresh candidate.'})}/>
                <span>{code} · {label}<small>{hint}</small></span>
              </label>)}
            </fieldset>
            <button type="submit" className="primary" disabled={busy || !scope.trim() || !recipient.trim()}>Generate preview</button>
          </form>
        </Panel>
        <Panel wide title="Candidate preview" hint="Inspect the local changes before review.">
          {preview ? <>
            {preview.changes.length > 0 ? <>
              <div className="table-scroll candidate-table" tabIndex={0} role="region" aria-label="Candidate changes">
                <table><thead><tr><th scope="col">Record</th><th scope="col">Original</th><th scope="col">Candidate ({preview.condition})</th></tr></thead>
                  <tbody>{preview.changes.map((change, row) => <tr key={row}>
                    <td>{change.record}<br/><span className="mono">{change.path}</span></td><td>{originals?.[row] ?? 'Hidden'}</td>
                    <td>{preview.condition === 'C1' ? change.candidate.split('[redacted]').map((part, index) =>
                      <Fragment key={index}>{index > 0 && <mark>[redacted]</mark>}{part}</Fragment>) : change.candidate}</td>
                  </tr>)}</tbody></table>
              </div>
              <div className="actions">
                <button disabled={busy} onClick={() => originals ? setOriginals(undefined) : void run(() => reviewAction('reveal'))}>
                  {originals ? 'Hide originals' : 'Reveal originals locally'}
                </button>
              </div>
            </> : <p className="notice">{preview.condition === 'C0' ? 'Original bytes retained for private comparison.' : 'The detector found no matching values to transform.'}</p>}
            {preview.repeatedTokens > 0 && <p className="notice">{preview.repeatedTokens} scoped token values can link records within this release.</p>}
            {preview.collisions > 0 && <p className="notice">{preview.collisions} generalised values cover distinct source values.</p>}
            <dl>
              <Item label="STIX and profile checks"><Status tone="pass">pass</Status></Item>
              <Item label="Development policy"><Status tone={preview.decision ? 'stop' : 'pass'}>{preview.decision ? 'withheld' : 'permits review'}</Status></Item>
              <Item label="External domains"><span className="mono">{[...new Set(source?.inventory.flatMap(row => row.value ? [row.value] : []))].join(', ')}</span></Item>
            </dl>
            {preview.decision && <p className="notice stop" role="status">{preview.decision.message}</p>}
            <div className="actions"><button className="primary" disabled={busy} onClick={() => {setOriginals(undefined); move(2);}}>See evidence</button></div>
          </> : <p className={`notice ${withheld ? 'stop' : ''}`}>{withheld?.message ?? 'Generate a candidate to see the affected fields and validation checks.'}</p>}
        </Panel>
      </>}
      {step === 2 && <Benchmark purpose={purposeText}
        detectedField={source?.inventory.find(row => row.kind !== 'External indicator')?.kind}
        back={() => move(1)} next={() => move(3)}/>}
      {step === 3 && <>
        <Panel title={preview && !blocked ? 'Approve and export' : 'Withheld'} hint={preview ? `Candidate ${preview.condition} · ${purposeText} · ${preview.policy}` : 'A current, permitted candidate is required.'}>
          {preview && !blocked ? <>
            <dl>
              <Item label="Structural validation"><Status tone="pass">pass</Status></Item>
              <Item label="Policy permits purpose"><Status tone="pass">pass</Status></Item>
              <Item label="Analyst review"><Status tone={approval ? 'pass' : undefined}>{approval ? 'approved' : 'pending'}</Status></Item>
              <Item label={approval ? 'Approved digest' : 'Candidate digest'}><span className="mono digest">{approval || preview.digest}</span></Item>
            </dl>
            <p className="notice pass" role="status">{downloaded ? 'Approved download sent to your browser.' : 'Export downloads exactly the approved bytes.'}</p>
            <div className="actions">
              {approval ? <button className="primary" disabled={busy} onClick={() => void run(() => reviewAction('export'))}>Export approved file</button>
                : <button className="primary" disabled={busy} onClick={() => void run(() => reviewAction('approve'))}>Approve candidate</button>}
            </div>
          </> : <>
            <dl>
              <Item label="Status"><Status tone="stop">withheld</Status></Item>
              <Item label="Reason code"><span className="mono">{blocked?.code ?? 'STALE_REVIEW'}</span></Item>
            </dl>
            <p className="notice stop" role="status">{blocked?.message ?? 'Generate and review a current candidate.'}</p>
            <div className="actions"><button disabled>Export unavailable</button></div>
          </>}
        </Panel>
        <Panel title="Release review" hint="Return to the preview to review changed fields, update the recipient or choose a purpose.">
          <button onClick={() => move(1)} disabled={busy}>Back to preview</button>
        </Panel>
      </>}
    </main>
  </>;
}

createRoot(document.getElementById('root')!).render(<App />);
