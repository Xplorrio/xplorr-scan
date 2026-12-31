// Turns a Trivy misconfiguration report into a short list, writes it to the
// job summary and, with a connection id, sends it to Xplorr. Trivy's report
// holds lines of your code (CauseMetadata.Code): they are never copied.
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
  return [...issues.values()].sort((a, b) => RANK.indexOf(a.severity) - RANK.indexOf(b.severity)
    || a.file.localeCompare(b.file) || a.line - b.line);
}

const cell = v => String(v ?? '').replace(/[\r\n]+/g, ' ').replace(/[\\|<>`[\]]/g, c => `&#${c.charCodeAt(0)};`);

export function toSummary(issues) {
  const count = s => issues.filter(i => i.severity === s).length;
  const lines = ['## Xplorr scan', '', issues.length ? RANK.filter(count).map(s => `${count(s)} ${s}`).join(', ') : 'No issues found.'];
  if (issues.length) {
    lines.push('', '| Severity | Issue | Where | Fix |', '|---|---|---|---|');
    for (const i of issues.slice(0, 50)) {
      const rule = /^https:\/\/avd\.aquasec\.com\/[\w/.-]+$/.test(i.url || '') ? `[${cell(i.rule)}](${i.url})` : cell(i.rule);
      lines.push(`| ${cell(i.severity)} | ${cell(i.title)} (${rule}) | ${cell(i.file)}${i.line ? `:${i.line}` : ''} ${cell(i.resource)} | ${cell(i.fix)} |`);
    }
    if (issues.length > 50) lines.push('', `${issues.length - 50} more are not shown here.`);
  }
  return `${lines.join('\n')}\n`;
}

/* Signs in with GitHub's OIDC token: it proves which repository is reporting,
   so there is no Xplorr secret to store. */
async function send(issues, { url, connection, env }) {
  if (!env.ACTIONS_ID_TOKEN_REQUEST_URL) throw new Error('No OIDC token: add "id-token: write" to the permissions of this job');
  const signed = await fetch(`${env.ACTIONS_ID_TOKEN_REQUEST_URL}&audience=xplorr:${connection}`, {
    headers: { Authorization: `Bearer ${env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}` },
  });
  if (!signed.ok) throw new Error(`GitHub gave no OIDC token: HTTP ${signed.status}`);
  const { value } = await signed.json();
  const res = await fetch(`${url}/api/sec/security/github/${connection}/iac`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${value}`, 'Content-Type': 'application/json' },
    // One over the limit tells Xplorr the list was longer, so it closes nothing.
    body: JSON.stringify({ issues: issues.slice(0, MAX + 1) }),
  });
  const text = (await res.text()).slice(0, 300);
  if (!res.ok) throw new Error(`Xplorr answered HTTP ${res.status}: ${text}`);
  return text;
}

async function main(env) {
  const issues = toIssues(JSON.parse(readFileSync(env.REPORT, 'utf8')), env.GITHUB_WORKSPACE);
  if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, toSummary(issues));
  console.log(`${issues.length} issues found`);
  const connection = env.CONNECTION_ID;
  if (!connection) return;
  if (!/^[0-9a-f-]{36}$/i.test(connection)) throw new Error('connection-id is not a valid id. Copy it from Security > Coverage in Xplorr');
  if (!UPLOAD_EVENTS.includes(env.GITHUB_EVENT_NAME)) {
    console.log(`Not sent to Xplorr: a ${env.GITHUB_EVENT_NAME} run is not the state of the default branch`);
    return;
  }
  console.log(`Sent to Xplorr: ${await send(issues, { url: env.XPLORR_URL, connection, env })}`);
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  main(process.env).catch(err => { console.error(`::error::${err.message}`); process.exit(1); });
}
