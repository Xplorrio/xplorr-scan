// Turns the reports of Trivy (infrastructure code) and Opengrep (application
// code) into short lists, writes them to the job summary and, with a connection
// id, sends them to Xplorr. Both reports hold lines of your code
// (CauseMetadata.Code, extra.lines): they are never copied.
import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const RANK = ['critical', 'high', 'medium', 'low', 'unknown'];
const MAX = 1000; // what Xplorr stores per repository
const UPLOAD_EVENTS = ['push', 'schedule', 'workflow_dispatch'];

/* One entry per rule, file and resource. Copies made by count or for_each are
   one resource in the code. */
export function toIssues(report, root = '.') {
  const issues = new Map();
  for (const result of report.Results || []) {
    for (const m of result.Misconfigurations || []) {
      if (m.Status && m.Status !== 'FAIL') continue;
      const cause = m.CauseMetadata || {};
      let file = result.Target;
      let line = cause.StartLine || null;
      // Code of a downloaded module is not in this repository, so point at the
      // outermost module block that calls it.
      if (!existsSync(join(root, file))) {
        const call = (cause.Occurrences || []).filter(o => o.Filename && existsSync(join(root, o.Filename))).pop();
        if (call) { file = call.Filename; line = call.Location?.StartLine || null; }
      }
      const resource = (cause.Resource || '').replace(/\[[^\]]*\]/g, '') || null;
      const severity = String(m.Severity).toLowerCase();
      const issue = {
        rule: m.ID, title: m.Title, severity: RANK.includes(severity) ? severity : 'unknown',
        file, line, resource, fix: m.Resolution || null, url: m.PrimaryURL || null,
      };
      const key = JSON.stringify([issue.rule, file, resource]);
      if (!issues.has(key)) issues.set(key, issue);
    }
  }
  return worstFirst([...issues.values()]);
}

const worstFirst = list => list.sort((a, b) => RANK.indexOf(a.severity) - RANK.indexOf(b.severity)
  || a.file.localeCompare(b.file) || a.line - b.line);

/* One entry per rule and file: ten queries built the same wrong way in one
   file are one thing to fix. */
export function toCodeIssues(report) {
  const issues = new Map();
  for (const r of report.results || []) {
    const rule = r.check_id.split('.').pop();
    const file = r.path.replace(/^\.\//, '');
    const key = JSON.stringify([rule, file]);
    if (!issues.has(key)) {
      issues.set(key, {
        rule, title: r.extra.message, severity: r.extra.severity === 'ERROR' ? 'high' : 'medium', file, lines: [],
        fix: r.extra.metadata?.fix || null, cwe: r.extra.metadata?.cwe || null,
      });
    }
    issues.get(key).lines.push(r.start.line);
  }
  return worstFirst([...issues.values()].map(i => {
    const lines = [...new Set(i.lines)].sort((a, b) => a - b);
    return { ...i, line: lines[0], lines: lines.slice(0, 50) };
  }));
}

const cell = v => String(v ?? '').replace(/[\r\n]+/g, ' ').replace(/[\\|<>`[\]]/g, c => `&#${c.charCodeAt(0)};`);

export function toSummary(issues, heading = 'Xplorr scan') {
  const count = s => issues.filter(i => i.severity === s).length;
  const lines = [`## ${heading}`, '', issues.length ? RANK.filter(count).map(s => `${count(s)} ${s}`).join(', ') : 'No issues found.'];
  if (issues.length) {
    lines.push('', '| Severity | Issue | Where | Fix |', '|---|---|---|---|');
    for (const i of issues.slice(0, 50)) {
      const cwe = /^CWE-(\d+)$/.exec(i.cwe || '');
      const rule = cwe ? `[${cell(i.rule)}](https://cwe.mitre.org/data/definitions/${cwe[1]}.html)` : /^https:\/\/avd\.aquasec\.com\/[\w/.-]+$/.test(i.url || '') ? `[${cell(i.rule)}](${i.url})` : cell(i.rule);
      lines.push(`| ${cell(i.severity)} | ${cell(i.title)} (${rule}) | ${cell(i.file)}${i.line ? `:${(i.lines || [i.line]).join(', ')}` : ''} ${cell(i.resource)} | ${cell(i.fix)} |`);
    }
    if (issues.length > 50) lines.push('', `${issues.length - 50} more are not shown here.`);
  }
  return `${lines.join('\n')}\n`;
}

/* Signs in with GitHub's OIDC token: it proves which repository is reporting,
   so there is no Xplorr secret to store. */
async function send(kind, body, { url, connection, env }) {
  if (!env.ACTIONS_ID_TOKEN_REQUEST_URL) throw new Error('No OIDC token: add "id-token: write" to the permissions of this job');
  const signed = await fetch(`${env.ACTIONS_ID_TOKEN_REQUEST_URL}&audience=xplorr:${connection}`, {
    headers: { Authorization: `Bearer ${env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}` },
  });
  if (!signed.ok) throw new Error(`GitHub gave no OIDC token: HTTP ${signed.status}`);
  const { value } = await signed.json();
  const res = await fetch(`${url}/api/sec/security/github/${connection}/${kind}`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${value}`, 'Content-Type': 'application/json' },
    // One over the limit tells Xplorr the list was longer, so it closes nothing.
    body: JSON.stringify({ ...body, issues: body.issues.slice(0, MAX + 1) }),
  });
  const text = (await res.text()).slice(0, 300);
  if (!res.ok) throw new Error(`Xplorr answered HTTP ${res.status}: ${text}`);
  return text;
}

async function main(env) {
  const issues = toIssues(JSON.parse(readFileSync(env.REPORT, 'utf8')), env.GITHUB_WORKSPACE);
  const reports = [['iac', { issues }, 'Xplorr scan: infrastructure code']];
  if (env.CODE_REPORT) {
    const report = JSON.parse(readFileSync(env.CODE_REPORT, 'utf8'));
    // A file that took too long was not fully read: tell Xplorr to close nothing.
    const partial = (report.errors || []).some(e => /timeout|memory/i.test(JSON.stringify(e.type)));
    reports.push(['code', { issues: toCodeIssues(report), partial }, 'Xplorr scan: application code']);
  }
  for (const [kind, body, heading] of reports) {
    if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, toSummary(body.issues, heading));
    console.log(`${kind}: ${body.issues.length} issues found`);
  }
  const connection = env.CONNECTION_ID;
  if (!connection) return;
  if (!/^[0-9a-f-]{36}$/i.test(connection)) throw new Error('connection-id is not a valid id. Copy it from Security > Coverage in Xplorr');
  if (!UPLOAD_EVENTS.includes(env.GITHUB_EVENT_NAME)) {
    console.log(`Not sent to Xplorr: a ${env.GITHUB_EVENT_NAME} run is not the state of the default branch`);
    return;
  }
  for (const [kind, body] of reports) {
    console.log(`${kind} sent to Xplorr: ${await send(kind, body, { url: env.XPLORR_URL, connection, env })}`);
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  main(process.env).catch(err => { console.error(`::error::${err.message}`); process.exit(1); });
}
