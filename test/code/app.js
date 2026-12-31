// A line that ends in "bad: <rule>" must be reported by that rule. Every other line must not.
const { exec, execFile } = require('child_process');
const fs = require('fs');
const path = require('path');

const SORT = { name: 'name', age: 'age' };

function filters(q) {
  const params = [];
  const conditions = [];
  if (q.name) { params.push(q.name); conditions.push(`name = $${params.length}`); }
  return { params, where: conditions.join(' AND ') };
}

app.get('/users', async (req, res) => {
  const { name, ids } = req.query;
  await db.query(`SELECT * FROM users WHERE name = '${name}'`); // bad: js-sql-injection
  await db.query("SELECT * FROM users WHERE name = '" + req.body.name.trim() + "'"); // bad: js-sql-injection
  const sql = 'SELECT * FROM users ORDER BY ' + name;
  await db.query(sql); // bad: js-sql-injection

  await db.query('SELECT * FROM users WHERE name = $1', [name]);
  await db.query(`SELECT * FROM users LIMIT ${Number(req.query.limit)}`);
  await db.query(`SELECT * FROM users ORDER BY ${SORT[req.query.sort]}`);
  const marks = ids.map((_, i) => `$${i + 1}`).join(',');
  await db.query(`SELECT * FROM users WHERE id IN (${marks})`, ids);
  const { params, where } = filters(req.query);
  await db.query(`SELECT * FROM users WHERE ${where}`, params);
});

app.post('/run', (req, res) => {
  exec(`convert ${req.body.file} out.png`); // bad: js-command-injection
  execFile('convert', [req.body.file, 'out.png']);
  /a+/.exec(req.body.file);
  eval(req.body.code); // bad: js-code-injection
  JSON.parse(req.body.code);
});

app.get('/file', (req, res) => {
  fs.readFileSync(path.join('/data', req.query.name)); // bad: js-path-traversal
  fs.readFileSync(path.join('/data', path.basename(req.query.name)));
  res.download(req.params.name, { root: '/data' });
});

app.get('/fetch', async (req, res) => {
  await fetch(req.query.url); // bad: js-ssrf
  await fetch(`https://api.example.com/users/${req.query.id}`);
  res.redirect(req.query.next); // bad: js-open-redirect
  res.redirect(`/users/${req.query.id}`);
});
