import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, mkdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const root = fileURLToPath(new URL('../', import.meta.url));
const origin = process.env.WORKBENCH_ORIGIN || 'http://127.0.0.1:8731';
const python = process.env.WORKBENCH_PYTHON || 'python3.13';
const evidence = process.env.WORKBENCH_SCREENSHOTS || join(root, 'evidence', 'm2');
const scratch = await mkdtemp(join(tmpdir(), 'cti-browser-'));
const source = join(root, 'fixtures', 'inputs', 'd01.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const original = sha(await readFile(source));
const browser = await chromium.launch({executablePath: process.env.CHROME_EXECUTABLE || undefined});

async function keyboardButton(page, name) {
  const target = page.getByRole('button', {name, exact: true});
  await page.getByRole('button', {name, exact: true, disabled: false}).waitFor();
  for (let attempt = 0; attempt < 35; attempt++) {
    if (await target.evaluate(el => el === document.activeElement)) {
      await page.keyboard.press('Enter');
      return;
    }
    await page.keyboard.press('Tab');
  }
  throw new Error(`Keyboard could not reach ${name}`);
}

try {
  await mkdir(evidence, {recursive: true});
  const context = await browser.newContext({viewport: {width: 1280, height: 800}});
  const external = [];
  await context.route('**/*', route => {
    if (new URL(route.request().url()).origin === origin) return route.continue();
    external.push(route.request().url());
    return route.abort();
  });
  const page = await context.newPage();
  const pageErrors = [];
  page.on('pageerror', error => pageErrors.push(error.message));
  await page.goto(origin);
  const post = (action, data) => context.request.post(`${origin}/api/${action}`, {headers: {origin}, data});
  await keyboardButton(page, 'Load synthetic case');
  await page.getByText('2 places', {exact: true}).waitFor();
  await page.screenshot({path: join(evidence, '01-import.png')});
  await keyboardButton(page, 'Continue to purpose');
  const previewResponse = page.waitForResponse(response => response.url().endsWith('/api/preview'));
  await keyboardButton(page, 'Generate preview');
  const preview = await (await previewResponse).json();
  assert.match(preview.digest, /^[a-f0-9]{64}$/);
  assert.equal(preview.changes[0].candidate.match(/\[redacted\]/g).length, 2);
  assert.equal((await post('export', {id: preview.id})).status(), 409);
  assert.equal((await browser.newContext().then(async anonymous => {
    try {
      return await anonymous.request.post(`${origin}/api/approve`, {headers: {origin}, data: {id: preview.id}});
    } finally { await anonymous.close(); }
  })).status(), 403);
  assert.equal((await context.request.post(`${origin}/api/export`, {data: {id: preview.id}})).status(), 403);
  await keyboardButton(page, 'Reveal originals locally');
  await page.getByText(/Sensor ws01/).waitFor();
  await page.screenshot({path: join(evidence, '02-preview.png'), fullPage: true});
  await keyboardButton(page, 'Hide originals');
  await page.getByText('Hidden', {exact: true}).waitFor();
  await keyboardButton(page, 'See evidence');
  await page.getByText('Benchmark results pending').waitFor();
  await page.screenshot({path: join(evidence, '03-evidence.png')});
  await keyboardButton(page, 'Continue to release');
  await keyboardButton(page, 'Approve candidate');
  const exportButton = page.getByRole('button', {name: 'Export approved file'});
  await exportButton.waitFor();
  const downloadEvent = page.waitForEvent('download');
  await keyboardButton(page, 'Export approved file');
  const download = await downloadEvent;
  const destination = join(scratch, 'approved.json');
  await download.saveAs(destination);
  const approved = await readFile(destination);
  assert.equal(sha(approved), preview.digest);
  assert.equal(approved.includes('ws01.ops.test'), false);
  assert.equal(Object.keys(JSON.parse(approved)).sort().join(','), 'id,objects,type');
  await page.getByText('Approved download sent to your browser.').waitFor();
  await page.screenshot({path: join(evidence, '04-approved.png')});

  const replay = join(scratch, 'research.json');
  const cli = (...args) => JSON.parse(execFileSync(python, ['-m', 'cti_workbench', ...args],
    {cwd: root, env: {...process.env, PYTHONPATH: 'src'}, encoding: 'utf-8'}));
  assert.equal(cli('replay', source, replay).candidate_digest, preview.digest);
  assert.deepEqual(await readFile(replay), approved);
  assert.equal(cli('score', replay, join(root, 'fixtures', 'scorer', 'd01-answer.json')).passed, true);
  assert.equal(sha(await readFile(source)), original);

  await keyboardButton(page, 'Back to preview');
  const blocking = page.getByLabel(/Blocking only/);
  await blocking.focus();
  await page.keyboard.press('ArrowDown');
  await page.getByText(/Purpose changed\. Generate/).waitFor();
  await keyboardButton(page, '04Release');
  await page.getByText('PURPOSE_CHANGED', {exact: true}).waitFor();
  assert.equal(await page.getByRole('button', {name: 'Export unavailable'}).isDisabled(), true);
  assert.equal((await post('export', {id: preview.id})).status(), 409);
  await page.screenshot({path: join(evidence, '05-withheld.png')});
  await page.setViewportSize({width: 390, height: 844});
  await page.screenshot({path: join(evidence, '06-narrow.png'), fullPage: true});
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth === innerWidth), true);
  await page.getByRole('button', {name: '01Import'}).click();
  await page.getByText('2 places', {exact: true}).waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth === innerWidth), true);
  await page.screenshot({path: join(evidence, '07-narrow-import.png'), fullPage: true});

  const audit = await (await context.request.get(`${origin}/api/audit`)).text();
  for (const value of ['ws01.ops.test', 'amber.example', 'blocking_domains', 'Partner SOC']) {
    assert.equal(audit.includes(value), false);
  }
  assert.match(audit, /APPROVED/);
  assert.match(audit, /EXPORTED/);
  assert.match(audit, /STALE_REVIEW/);
  const fixtures = join(root, 'fixtures', 'inputs');
  const invalid = await post('import', await readFile(join(fixtures, 'broken-reference.json')));
  assert.equal((await invalid.json()).code, 'UNRESOLVED_REFERENCE');
  await page.locator('input[type=file]').setInputFiles(join(fixtures, 'benign.json'));
  await page.getByText('cobalt.example', {exact: true}).waitFor();
  await page.locator('input[type=file]').setInputFiles({name: 'synthetic.json', mimeType: 'application/json', buffer: Buffer.from('{"a":')});
  await page.getByRole('alert').getByText(/Check JSON syntax/).waitFor();
  const keyFile = process.env.WORKBENCH_KEY_FILE;
  const pilotRun = process.env.WORKBENCH_PILOT_RUN;
  if (pilotRun) {
    const baseline = await readFile(join(pilotRun, 'D01-C0.json'));
    assert.equal((await post('pilot')).status(), 404);
    assert.equal((await context.request.get(`${origin}/D01-C0.json`)).status(), 404);
    assert.equal((await post('export', {id: sha(baseline)})).status(), 409);
  }
  const conditionDigests = {};
  if (keyFile) {
    const linkedPath = join(fixtures, 'm2-linked.json');
    const linked = await readFile(linkedPath);
    const recipient = 'Partner SOC (external)';
    const scope = 'M2 verification';
    assert.equal((await post('import', linked)).status(), 200);
    for (const condition of ['C0', 'C1', 'C2', 'C3']) {
      assert.equal((await post('purpose', {purpose: 'blocking', recipient, scope, condition})).status(), 200);
      const generated = await (await post('preview')).json();
      const privatePath = join(scratch, `research-${condition}.json`);
      const outcome = cli('replay', linkedPath, privatePath, '--condition', condition,
        '--recipient', recipient, '--scope', scope, '--key-file', keyFile);
      const raw = await readFile(privatePath);
      assert.equal(generated.digest, outcome.candidate_digest);
      assert.equal(generated.digest, sha(raw));
      conditionDigests[condition] = generated.digest;
      assert.equal(cli('score', privatePath, join(root, 'fixtures', 'scorer', 'm2-blocking-answer.json')).passed, true);
      if (condition === 'C0' || condition === 'C3') {
        const reason = condition === 'C0' ? 'BASELINE_PRIVATE' : 'LINKAGE_NOT_AUTHORISED';
        assert.equal(generated.decision.code, reason);
        assert.equal((await (await post('approve', {id: generated.id})).json()).code, reason);
        assert.equal((await (await post('export', {id: generated.id})).json()).code, reason);
      } else {
        assert.equal(generated.decision, null);
        if (condition === 'C2') assert.equal(generated.collisions, 1);
        assert.equal((await post('approve', {id: generated.id})).status(), 200);
        const output = await post('export', {id: generated.id});
        assert.deepEqual(await output.body(), raw);
      }
    }
    assert.equal(sha(await readFile(linkedPath)), sha(linked));
    await page.setViewportSize({width: 1280, height: 800});
    await page.locator('input[type=file]').setInputFiles(linkedPath);
    await page.getByText('9 objects', {exact: true}).waitFor();
    await keyboardButton(page, 'Continue to purpose');
    await page.getByLabel('Recipient', {exact: true}).fill(recipient);
    await page.getByLabel('Release scope', {exact: true}).fill(scope);
    await page.getByLabel(/C3 · Scoped token/).check();
    const c3Preview = page.waitForResponse(response => response.url().endsWith('/api/preview'));
    await keyboardButton(page, 'Generate preview');
    const blockedC3 = await (await c3Preview).json();
    assert.equal(blockedC3.digest, conditionDigests.C3);
    await page.getByText(/scoped token values can link records/).waitFor();
    await page.screenshot({path: join(evidence, '08-c3-preview.png'), fullPage: true});
    await keyboardButton(page, 'See evidence');
    await keyboardButton(page, 'Continue to release');
    await page.getByText('LINKAGE_NOT_AUTHORISED', {exact: true}).waitFor();
    await page.screenshot({path: join(evidence, '09-c3-withheld.png')});
    await keyboardButton(page, 'Back to preview');
    await page.getByLabel(/Same-host correlation/).check();
    await keyboardButton(page, 'Generate preview');
    await page.getByText('permits review', {exact: true}).waitFor();
    await keyboardButton(page, 'See evidence');
    await keyboardButton(page, 'Continue to release');
    await keyboardButton(page, 'Approve candidate');
    await page.getByRole('button', {name: 'Export approved file'}).waitFor();
    assert.equal((await post('export', {id: blockedC3.id})).status(), 409);
    const correlationDownload = page.waitForEvent('download');
    await keyboardButton(page, 'Export approved file');
    const correlationPath = join(scratch, 'correlation.json');
    await (await correlationDownload).saveAs(correlationPath);
    assert.equal(sha(await readFile(correlationPath)), conditionDigests.C3);
    await page.getByText('Approved download sent to your browser.').waitFor();
    await page.screenshot({path: join(evidence, '10-c3-approved.png')});
  }
  assert.deepEqual(external, []);
  assert.deepEqual(pageErrors, []);
  const qaOrigin = process.env.WORKBENCH_EVIDENCE_QA_ORIGIN;
  if (qaOrigin) {
    const qaContext = await browser.newContext({viewport: {width: 1280, height: 800}});
    const qa = await qaContext.newPage();
    await qa.goto(qaOrigin);
    await keyboardButton(qa, 'Load synthetic case');
    await qa.getByText('2 places', {exact: true}).waitFor();
    await keyboardButton(qa, 'Continue to purpose');
    const qaPreview = qa.waitForResponse(response => response.url().endsWith('/api/preview'));
    await keyboardButton(qa, 'Generate preview');
    const reviewed = await (await qaPreview).json();
    await keyboardButton(qa, 'See evidence');
    await qa.getByText('C1 and C2 qualify.', {exact: false}).waitFor();
    await qa.getByText(/QA fixture only/).waitFor();
    await qa.getByText('Additional unauthorised true links observed.', {exact: true}).waitFor();
    await qa.screenshot({path: join(evidence, 'qa-evidence.png'), fullPage: true});
    await qa.getByLabel('Field assessed').selectOption('ip');
    await qa.getByText('The current catalogue has no reviewed result', {exact: false}).waitFor();
    const premature = await qaContext.request.post(`${qaOrigin}/api/export`, {
      headers: {origin: qaOrigin}, data: {id: reviewed.id},
    });
    assert.equal(premature.status(), 409);
  }
  console.log(JSON.stringify({browser: browser.version(), source_digest: original, approved_digest: preview.digest,
    exported_digest: sha(approved), replay_digest: sha(await readFile(replay)),
    linked_condition_digests: conditionDigests, external_requests: external.length, reviewed_evidence_qa: Boolean(qaOrigin)}, null, 2));
} finally {
  await browser.close();
  await rm(scratch, {recursive: true, force: true});
}
