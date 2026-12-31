import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { toIssues, toSummary } from '../report.mjs';

const root = fileURLToPath(new URL('./fixture', import.meta.url));
const script = fileURLToPath(new URL('../report.mjs', import.meta.url));
const id = '11111111-2222-4333-8444-555555555555';
const finding = (over = {}, cause = {}) => ({
  ID: 'AWS-0107', Title: 'Open', Severity: 'HIGH', Status: 'FAIL', Resolution: 'Close it',
  PrimaryURL: 'https://avd.aquasec.com/misconfig/aws-0107', ...over,
  CauseMetadata: { Resource: 'aws_x.y', StartLine: 3, Code: { Lines: [{ Content: 'SOURCE LINE' }] }, ...cause },
});
const report = (Target, ...Misconfigurations) => ({ Results: [{ Target, Misconfigurations }] });

test('copies of one resource are one issue, and no code is copied', () => {
  const list = toIssues(report('main.tf', finding({}, { Resource: 'aws_x.y["one"]' }), finding({}, { Resource: 'aws_x.y["two"]' })), root);
  assert.equal(list.length, 1);
  assert.equal(list[0].resource, 'aws_x.y');
  assert.doesNotMatch(JSON.stringify(list), /SOURCE LINE|one/);
});

test('a downloaded module is reported at the block that calls it', () => {
  const Occurrences = [{ Filename: 'some/module/main.tf', Location: { StartLine: 9 } }, { Filename: 'main.tf', Location: { StartLine: 1 } }];
  const [i] = toIssues(report('some/module/aws/main.tf', finding({}, { Occurrences })), root);
  assert.deepEqual([i.file, i.line], ['main.tf', 1]);
});

test('worst first, passed checks left out, an empty report is fine', () => {
  const list = toIssues(report('main.tf',
    finding({ ID: 'A-1', Severity: 'LOW' }), finding({ ID: 'A-2', Severity: 'ODD' }),
    finding({ ID: 'A-3', Severity: 'CRITICAL' }), finding({ ID: 'A-4', Status: 'PASS' })), root);
  assert.deepEqual(list.map(i => i.rule), ['A-3', 'A-1', 'A-2']);
  assert.deepEqual(toIssues({}), []);
  assert.match(toSummary([]), /No issues found/);
});

test('names from the code cannot break the summary table', () => {
  const text = toSummary(toIssues(report('main.tf', finding({ Title: 'a | b\n<img src=x>', PrimaryURL: 'javascript:alert(1)' })), root));
  assert.doesNotMatch(text, /<img|javascript/);
  assert.equal(text.trim().split('\n').at(-1).match(/\|/g).length, 5);
});

/* Runs report.mjs as the action does, against a fake GitHub and Xplorr. */
async function run(over = {}, status = 200) {
  const dir = mkdtempSync(join(tmpdir(), 'xplorr-scan-'));
  writeFileSync(join(dir, 'report.json'), JSON.stringify(report('main.tf', finding())));
  writeFileSync(join(dir, 'summary.md'), '');
  const seen = [];
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      seen.push({ url: req.url, auth: req.headers.authorization, body });
      const token = req.url.startsWith('/token');
      res.statusCode = token ? 200 : status;
      res.end(token ? '{"value":"signed"}' : '{"ok":true}');
    });
  });
  await new Promise(done => server.listen(0, '127.0.0.1', done));
  const base = `http://127.0.0.1:${server.address().port}`;
  const child = spawn(process.execPath, [script], {
    env: {
      PATH: process.env.PATH, REPORT: join(dir, 'report.json'), GITHUB_WORKSPACE: root, GITHUB_STEP_SUMMARY: join(dir, 'summary.md'),
      GITHUB_EVENT_NAME: 'push', XPLORR_URL: base, CONNECTION_ID: id,
      ACTIONS_ID_TOKEN_REQUEST_URL: `${base}/token?v=1`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'runner', ...over,
    },
  });
  let out = '';
  child.stdout.on('data', c => { out += c; });
  child.stderr.on('data', c => { out += c; });
  const code = await new Promise(done => child.on('close', done));
  server.close();
  return { code, out, seen, summary: readFileSync(join(dir, 'summary.md'), 'utf8') };
}

test('sends the issues with a signed token for this connection', async () => {
  const r = await run();
  assert.equal(r.code, 0, r.out);
  assert.equal(r.seen[0].url, `/token?v=1&audience=xplorr:${id}`);
  assert.equal(r.seen[1].url, `/api/sec/security/github/${id}/iac`);
  assert.equal(r.seen[1].auth, 'Bearer signed');
  assert.equal(JSON.parse(r.seen[1].body).issues[0].rule, 'AWS-0107');
  assert.doesNotMatch(r.seen[1].body, /SOURCE LINE/);
});

test('sends nothing without a connection or from a pull request, and still writes the summary', async () => {
  for (const over of [{ CONNECTION_ID: '' }, { GITHUB_EVENT_NAME: 'pull_request' }]) {
    const r = await run(over);
    assert.equal(r.code, 0, r.out);
    assert.equal(r.seen.length, 0);
    assert.match(r.summary, /AWS-0107/);
  }
});

test('a refused or unsigned report fails the job and says why', async () => {
  const refused = await run({}, 403);
  assert.equal(refused.code, 1);
  assert.match(refused.out, /HTTP 403/);
  assert.match((await run({ ACTIONS_ID_TOKEN_REQUEST_URL: '' })).out, /id-token: write/);
  assert.equal((await run({ CONNECTION_ID: 'your-connection-id' })).code, 1);
});

test('Trivy finds the known problems in the fixture', { skip: !process.env.TRIVY_BIN && 'TRIVY_BIN not set' }, () => {
  const json = execFileSync(process.env.TRIVY_BIN, ['config', '--quiet', '--format', 'json', root], { stdio: ['ignore', 'pipe', 'ignore'] });
  const list = toIssues(JSON.parse(json), root);
  const has = (rule, file) => list.filter(i => i.rule === rule && i.file === file).length;
  assert.equal(has('AWS-0107', 'main.tf'), 1); // open to the internet
  assert.equal(has('AWS-0086', 'main.tf'), 1); // two copies, one issue
  assert.equal(has('AWS-0086', 'modules/bucket/main.tf'), 1);
  assert.equal(has('DS-0002', 'Dockerfile'), 1); // runs as root
});
