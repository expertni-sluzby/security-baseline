// Tests of github-hardening.mjs:
//   node --test github-hardening/test/unit.test.mjs
//
// The real script runs against a fake `gh` and a fake GitHub API, both inside this test: a test must not read or change
// anything on GitHub and must not take a person's real token. PATH holds only the directory of the fake `gh`. The fake
// API on 127.0.0.1 holds the organization and the repositories of ../example.json (invented names and ids) in memory,
// answers only the calls the script makes, records them, and repeats the Authorization header in its error answers, so
// that the test sees the script keep the token off every output. A small module loaded with --import refuses every
// connection that does not go to 127.0.0.1. The fake answers two read-backs as GitHub was observed to answer them in an
// owner's run of 25 Dec 2026 (the fork approval and the update rule of a tag ruleset).
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, beforeEach, test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { randomBytes } from 'node:crypto';

const TOOL = fileURLToPath(new URL('../', import.meta.url));
const SCRIPT = join(TOOL, 'github-hardening.mjs');
const CONFIG = join(TOOL, 'example.json');
const CFG = JSON.parse(readFileSync(CONFIG, 'utf8'));
const ORG = CFG.organization.login;
const APP = CFG.repositories[0];
const PUBR = CFG.repositories[1];
const REPO = APP.name;
const PUB = PUBR.name;
const FULL = `${ORG}/${REPO}`;
const ACTIONS_APP_ID = 15368;
const LOGIN = APP.codeowners.owner;
const GH_ARGS = ['auth', 'token', '--hostname', 'github.com'];
const mod = await import(pathToFileURL(SCRIPT).href);
const { writeAllowed, rulesetBody, rulesetNow, codeownersProblems, configProblems, selectedActionsBody, workflowFindings, WORKFLOW_BODY, ACTIONS_BODY, FORK_PRIVATE_BODY, FORK_PUBLIC_BODY, SECURITY_BODY, REVIEW_BYPASS, STAGES, stageOf, parseArgs, summary } = mod;
const NAMES = { protection: APP.rulesets.protection.name, review: APP.rulesets.review.name, tags: APP.rulesets.tags.name, minimal: PUBR.rulesets.minimal.name };
const CODEOWNERS = `# test\n${APP.codeowners.paths.map((p) => `${p} @${LOGIN}`).join('\n')}\n`;

let dir;
let api;
let personToken;
const fake = (prefix) => `${prefix}FAKE_not_a_real_token_${randomBytes(12).toString('hex')}`;
const clone = (v) => JSON.parse(JSON.stringify(v));

// --- the fake GitHub API -------------------------------------------------------------------------------------------

function repoState(name, id, { isPrivate }) {
  return {
    id,
    name,
    private: isPrivate,
    security: { secret_scanning: { status: 'disabled' }, secret_scanning_push_protection: { status: 'disabled' } },
    permissions: { enabled: true, allowed_actions: 'all', sha_pinning_required: false },
    selected: { github_owned_allowed: true, verified_allowed: true, patterns_allowed: [] },
    workflow: { default_workflow_permissions: 'write', can_approve_pull_request_reviews: true },
    forkPublic: { approval_policy: 'first_time_contributors' },
    forkPrivate: { run_workflows_from_fork_pull_requests: true, send_write_tokens_to_workflows: true, send_secrets_and_variables: false, require_approval_for_fork_pr_workflows: false },
    rulesets: [],
    files: new Map(),
  };
}

function world() {
  const app = repoState(REPO, APP.id, { isPrivate: false });
  app.files.set('.github/CODEOWNERS', Buffer.from(CODEOWNERS));
  return {
    scopes: 'admin:org, repo, workflow',
    org: { login: ORG, id: CFG.organization.id, plan: { name: 'team' }, two_factor_requirement_enabled: false },
    membership: { state: 'active', role: 'admin', organization: { login: ORG, id: CFG.organization.id } },
    orgWorkflow: { default_workflow_permissions: 'write', can_approve_pull_request_reviews: true },
    repos: new Map([[REPO, app], [PUB, repoState(PUB, PUBR.id, { isPrivate: true })], ['bystander', repoState('bystander', 99, { isPrivate: false })]]),
    nextId: 500,
  };
}

function fakeGitHub() {
  const state = { requests: [], fail: {}, hang: null, w: null };
  const send = (res, status, body, headers = {}) => {
    res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
    res.end(body === undefined ? '' : JSON.stringify(body));
  };
  const error = (res, status, message) => send(res, status, { message, documentation_url: 'https://docs.github.com/rest' });
  const server = createServer((req, res) => {
    let text = '';
    req.on('data', (c) => { text += c; });
    req.on('end', () => {
      const url = new URL(req.url, 'http://127.0.0.1');
      const path = url.pathname;
      const body = text ? JSON.parse(text) : undefined;
      state.requests.push({ method: req.method, path, query: Object.fromEntries(url.searchParams), body });
      const w = state.w;
      const routeKey = `${req.method} ${path}`;
      if (state.hang === routeKey) return undefined;
      if (state.fail[routeKey]) return error(res, state.fail[routeKey], `denied for ${req.headers.authorization}`);
      if (req.headers.authorization !== `Bearer ${personToken}`) return error(res, 401, `Bad credentials (${req.headers.authorization})`);
      if (req.method === 'GET' && path === '/user') return send(res, 200, { login: w.login ?? LOGIN, id: 4242 }, w.scopes === null ? {} : { 'X-OAuth-Scopes': w.scopes });
      if (req.method === 'GET' && path === `/user/memberships/orgs/${ORG}`) return send(res, 200, w.membership);
      if (req.method === 'GET' && path === `/orgs/${ORG}`) return send(res, 200, w.org);
      if (path === `/orgs/${ORG}/actions/permissions/workflow`) {
        if (req.method === 'GET') return send(res, 200, w.orgWorkflow);
        if (req.method === 'PUT') { Object.assign(w.orgWorkflow, body); return send(res, 204); }
      }
      if (req.method === 'GET' && path === `/orgs/${ORG}/repos`) return send(res, 200, [...w.repos.values()].map((r) => ({ name: r.name, full_name: `${ORG}/${r.name}`, private: r.private })));
      if (req.method === 'GET' && path === '/apps/github-actions') return send(res, 200, { id: ACTIONS_APP_ID, slug: 'github-actions', name: 'GitHub Actions', owner: { login: 'github' } });
      const seg = path.split('/').slice(1);
      if (seg[0] === 'repos' && seg[1] === ORG && w.repos.has(seg[2])) {
        const r = w.repos.get(seg[2]);
        const rest = seg.slice(3).join('/');
        if (rest === '') {
          // Without name and full_name: the script takes every name from its configuration, never from an answer.
          const json = () => ({ id: r.id, owner: { login: ORG, id: CFG.organization.id }, private: r.private, archived: false, default_branch: 'main', security_and_analysis: r.security });
          if (req.method === 'GET') return send(res, 200, json());
          if (req.method === 'PATCH') {
            if (state.secretScanningUnavailable) return error(res, 422, 'Secret scanning is not available for this repository');
            for (const [k, v] of Object.entries(body.security_and_analysis ?? {})) r.security[k] = v;
            return send(res, 200, json());
          }
        }
        if (rest === 'actions/permissions') {
          if (req.method === 'GET') return send(res, 200, { ...r.permissions, selected_actions_url: 'x' });
          if (req.method === 'PUT') { r.permissions = { ...body }; return send(res, 204); }
        }
        if (rest === 'actions/permissions/selected-actions') {
          if (r.permissions.allowed_actions !== 'selected') return error(res, 409, 'allowed_actions is not selected');
          if (req.method === 'GET') return send(res, 200, r.selected);
          if (req.method === 'PUT') { r.selected = { ...body }; return send(res, 204); }
        }
        if (rest === 'actions/permissions/workflow') {
          if (req.method === 'GET') return send(res, 200, r.workflow);
          if (req.method === 'PUT') { r.workflow = { ...body }; return send(res, 204); }
        }
        if (rest === 'actions/permissions/fork-pr-contributor-approval') {
          if (req.method === 'GET') return send(res, 200, r.forkPublic);
          if (req.method === 'PUT') { r.forkPublic = { ...body }; return send(res, 204); }
        }
        if (rest === 'actions/permissions/fork-pr-workflows-private-repos') {
          if (!r.private) return error(res, 422, 'only for private repositories');
          if (req.method === 'GET') return send(res, 200, r.forkPrivate);
          if (req.method === 'PUT') {
            // As GitHub answered an owner's run of 25 Dec 2026: 204, and with the runs off the approval reads back false.
            const approval = body.run_workflows_from_fork_pull_requests === true ? (body.require_approval_for_fork_pr_workflows ?? r.forkPrivate.require_approval_for_fork_pr_workflows) : false;
            r.forkPrivate = { ...body, require_approval_for_fork_pr_workflows: approval };
            return send(res, 204);
          }
        }
        if (rest === 'rulesets') {
          if (req.method === 'GET') return send(res, 200, r.rulesets.map((x) => ({ id: x.id, name: x.name, target: x.target, enforcement: x.enforcement, source_type: 'Repository', source: `${ORG}/${r.name}` })));
          if (req.method === 'POST') {
            if (state.rulesetsUnavailable) return error(res, 403, 'Upgrade to GitHub Pro or make this repository public to enable this feature.');
            const x = { id: w.nextId++, source_type: 'Repository', source: `${ORG}/${r.name}`, ...clone(body) };
            r.rulesets.push(x);
            return send(res, 201, x);
          }
        }
        const rs = /^rulesets\/(\d+)$/.exec(rest);
        if (rs) {
          const x = r.rulesets.find((y) => y.id === Number(rs[1]));
          if (!x) return error(res, 404, 'Not Found');
          if (req.method === 'GET') {
            const answer = clone(x);
            answer.bypass_actors = (answer.bypass_actors ?? []).map((a) => (a.actor_type === 'OrganizationAdmin' ? { ...a, actor_id: 1 } : a));
            // As GitHub answered an owner's run of 25 Dec 2026: the update rule created with
            // {update_allows_fetch_and_merge: false} reads back without parameters.
            answer.rules = (answer.rules ?? []).map((y) => (y.type === 'update' && y.parameters?.update_allows_fetch_and_merge === false ? { type: 'update' } : y));
            return send(res, 200, { ...answer, current_user_can_bypass: 'never' });
          }
          if (req.method === 'PUT') { Object.assign(x, clone(body)); return send(res, 200, x); }
        }
        if (req.method === 'GET' && rest.startsWith('contents/')) {
          const p = rest.slice('contents/'.length);
          if (!r.files.has(p)) return error(res, 404, 'Not Found');
          return send(res, 200, { type: 'file', encoding: 'base64', path: p, content: r.files.get(p).toString('base64').replace(/(.{60})/g, '$1\n') });
        }
      }
      return error(res, 404, `no route ${routeKey} for ${req.headers.authorization}`);
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, state, port: server.address().port })));
}

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'github-hardening-unit-'));
  api = await fakeGitHub();
  mkdirSync(join(dir, 'bin'));
  writeFileSync(join(dir, 'gh.mjs'), [
    "import { appendFileSync, readFileSync } from 'node:fs';",
    `appendFileSync(${JSON.stringify(join(dir, 'gh-calls'))}, JSON.stringify(process.argv.slice(2)) + '\\n');`,
    `process.stdout.write(readFileSync(${JSON.stringify(join(dir, 'gh-answer'))}, 'utf8'));`,
  ].join('\n'));
  writeFileSync(join(dir, 'bin', 'gh'), `#!/bin/sh\nexec "${process.execPath}" "${join(dir, 'gh.mjs')}" "$@"\n`, { mode: 0o755 });
  writeFileSync(join(dir, 'connect-hook.mjs'), [
    "import net from 'node:net';",
    "import { appendFileSync } from 'node:fs';",
    'const original = net.Socket.prototype.connect;',
    'net.Socket.prototype.connect = function connect(...args) {',
    '  let options = args[0];',
    '  if (Array.isArray(options)) options = options[0];',
    "  if (typeof options !== 'object' || options === null) options = { port: args[0], host: args[1] };",
    "  const host = options.path ? `unix:${options.path}` : (options.host ?? 'localhost');",
    `  appendFileSync(${JSON.stringify(join(dir, 'connections'))}, host + '\\n');`,
    "  if (host !== '127.0.0.1') { process.nextTick(() => this.destroy(new Error('test hook: connection to ' + host + ' refused'))); return this; }",
    '  return original.apply(this, args);',
    '};',
  ].join('\n'));
});

after(() => {
  api.server.close();
  rmSync(dir, { recursive: true, force: true });
});

beforeEach(() => {
  personToken = fake('gho_');
  writeFileSync(join(dir, 'gh-answer'), `${personToken}\n`);
  Object.assign(api.state, { requests: [], fail: {}, hang: null, w: world(), secretScanningUnavailable: false, rulesetsUnavailable: false });
  for (const f of ['gh-calls', 'connections']) rmSync(join(dir, f), { force: true });
});

/** Runs the script with --config <config> (the example unless named) and the arguments. */
function script(args = [], { input, env = {}, config = CONFIG } = {}) {
  const fullEnv = { PATH: join(dir, 'bin'), HOME: dir, GITHUB_HARDENING_TEST_BASE_URL: `http://127.0.0.1:${api.port}`, ...env };
  const argv = config === null ? args : ['--config', config, ...args];
  return new Promise((resolve) => {
    const child = spawn(process.execPath, ['--import', pathToFileURL(join(dir, 'connect-hook.mjs')).href, SCRIPT, ...argv], { cwd: dir, env: fullEnv, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => { stdout += c; });
    child.stderr.on('data', (c) => { stderr += c; });
    if (input !== undefined) child.stdin.write(input);
    child.stdin.end();
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

/** A configuration file in the test directory, made from the example by `change`. */
function configFile(name, change) {
  const cfg = clone(CFG);
  change(cfg);
  const file = join(dir, name);
  writeFileSync(file, JSON.stringify(cfg));
  return { file, cfg };
}

const FIRST = ['--only', 'actions', '--only', 'repository', '--only', 'org', '--yes'];
const RULESETS = ['--only', 'rulesets', '--yes'];
const writes = () => api.state.requests.filter((r) => r.method !== 'GET');
const ghCalls = () => (existsSync(join(dir, 'gh-calls')) ? readFileSync(join(dir, 'gh-calls'), 'utf8').trim().split('\n').map((l) => JSON.parse(l)) : []);
const repo = (name = REPO) => api.state.w.repos.get(name);
const rowOf = (stdout, setting) => stdout.split('\n').find((l) => l.startsWith(`${setting} |`));
function assertClean(run) {
  for (const [label, text] of [['stdout', run.stdout], ['stderr', run.stderr]]) {
    assert.ok(!text.includes(personToken), `${label} contains the token`);
    assert.doesNotMatch(text, /Bearer /, `${label} contains an Authorization header`);
  }
}

// --- the runs ------------------------------------------------------------------------------------------------------

test('--check sends only GET, takes the token once from gh, and shows every row; exit 3 while a row differs', async () => {
  const run = await script(['--check']);
  assert.equal(run.code, 3, run.stderr);
  assert.deepEqual(writes(), []);
  assert.deepEqual(ghCalls(), [GH_ARGS]);
  assertClean(run);
  assert.match(rowOf(run.stdout, `org ${ORG}: workflow token permissions`), /\| differs$/);
  assert.match(rowOf(run.stdout, `${REPO}: ruleset "${NAMES.protection}"`), /missing .*no bypass \| differs$/);
  assert.match(rowOf(run.stdout, `${REPO}: ruleset "${NAMES.review}"`), /missing .*bypass OrganizationAdmin \(pull_request\) \| differs$/);
  assert.match(rowOf(run.stdout, `${PUB}: ruleset "${NAMES.minimal}"`), /no force push, no deletion; no bypass \| differs$/);
  assert.match(rowOf(run.stdout, `org ${ORG}: two-factor authentication required`), /false .*\| manual$/);
  assert.match(rowOf(run.stdout, `org ${ORG}: classic tokens`), /no REST API .*\| manual$/);
  // The manual note of the configuration is a row of its own.
  assert.equal(rowOf(run.stdout, `${PUB}: pull request required`), `${PUB}: pull request required | not set | ${PUBR.manual[0].target} | manual`);
  // The organization's setting reaches every repository of the organization; the row lists them.
  assert.match(rowOf(run.stdout, `org ${ORG}: repositories the stage org affects`), new RegExp(`3: bystander, ${REPO}, ${PUB} \\| every repository.*\\| info$`));
  assert.match(run.stdout, /^NOT ALL VERIFIED: \d+ differ, \d+ manual or unverifiable/m);
  // The CODEOWNERS is as the target; the signed-in account is the code owner, so there is no row about it.
  assert.match(rowOf(run.stdout, `${REPO}: .github/CODEOWNERS on main`), /\| as the target \|.*\| ok$/);
  assert.equal(rowOf(run.stdout, `${REPO}: code owner`), undefined);
  // A repository without "settings" has no settings rows; no request goes to its settings or to a repository the
  // configuration does not name.
  assert.equal(rowOf(run.stdout, `${PUB}: Actions policy`), undefined);
  assert.ok(api.state.requests.every((r) => !r.path.includes('/bystander')));
  assert.ok(api.state.requests.every((r) => !r.path.startsWith(`/repos/${ORG}/${PUB}/actions`)));
  // The order of the rows: organization, settings, rulesets, manual notes, CODEOWNERS.
  const order = run.stdout.split('\n').filter((l) => / \| (ok|info|differs|manual|unreadable)$/.test(l)).map((l) => l.split(' | ')[0]);
  assert.deepEqual(order, [
    `org ${ORG}: plan`, `org ${ORG}: two-factor authentication required`, `org ${ORG}: fine-grained tokens need approval`,
    `org ${ORG}: fine-grained tokens maximum lifetime`, `org ${ORG}: classic tokens`, `org ${ORG}: workflow token permissions`,
    `org ${ORG}: repositories the stage org affects`, `${REPO}: visibility`, `${REPO}: secret scanning, push protection`,
    `${REPO}: workflow token permissions`, `${REPO}: Actions policy`, `${REPO}: allowed actions`, `${REPO}: workflows of fork pull requests`,
    `${REPO}: ruleset "${NAMES.protection}"`, `${REPO}: ruleset "${NAMES.review}"`, `${REPO}: ruleset "${NAMES.tags}"`,
    `${PUB}: ruleset "${NAMES.minimal}"`, `${PUB}: pull request required`, `${REPO}: .github/CODEOWNERS on main`,
  ]);
});

test('the stages apply exactly the planned writes, the rulesets in a run of their own; a second run changes nothing', async () => {
  const first = await script(FIRST);
  assert.equal(first.code, 0, first.stderr + first.stdout);
  assertClean(first);
  assert.ok(!writes().some((w) => w.path.endsWith('/rulesets')), 'no ruleset before the stage rulesets');
  assert.match(first.stdout, /not in this run \(other stages\): .*\[rulesets\]/);
  const run = await script(RULESETS);
  assert.equal(run.code, 0, run.stderr + run.stdout);
  assertClean(run);
  const sent = writes().map((r) => `${r.method} ${r.path}`);
  assert.deepEqual(sent, [
    `PUT /orgs/${ORG}/actions/permissions/workflow`,
    `PATCH /repos/${FULL}`,
    `PUT /repos/${FULL}/actions/permissions/workflow`,
    `PUT /repos/${FULL}/actions/permissions`,
    `PUT /repos/${FULL}/actions/permissions/selected-actions`,
    `PUT /repos/${FULL}/actions/permissions/fork-pr-contributor-approval`,
    `POST /repos/${FULL}/rulesets`,
    `POST /repos/${FULL}/rulesets`,
    `POST /repos/${FULL}/rulesets`,
    `POST /repos/${ORG}/${PUB}/rulesets`,
  ]);
  assert.deepEqual(writes().filter((w) => w.path.endsWith('/rulesets')).map((w) => w.body.name), [NAMES.protection, NAMES.review, NAMES.tags, NAMES.minimal]);
  assert.ok(writes().every((r) => Object.keys(r.query).length === 0));
  const r = repo();
  assert.deepEqual(r.workflow, WORKFLOW_BODY);
  assert.deepEqual(api.state.w.orgWorkflow, WORKFLOW_BODY);
  assert.deepEqual(r.permissions, ACTIONS_BODY);
  assert.deepEqual(r.selected, selectedActionsBody(CFG));
  assert.deepEqual(r.forkPublic, FORK_PUBLIC_BODY);
  assert.equal(r.security.secret_scanning.status, 'enabled');
  assert.equal(r.security.secret_scanning_push_protection.status, 'enabled');
  // protection: no bypass at all; a pull request without approvals, the check, no force push, no deletion.
  const protection = r.rulesets.find((x) => x.name === NAMES.protection);
  assert.equal(protection.enforcement, 'active');
  assert.deepEqual(protection.bypass_actors, []);
  assert.deepEqual(protection.conditions, { ref_name: { include: ['~DEFAULT_BRANCH'], exclude: [] } });
  assert.deepEqual(protection.rules.map((x) => x.type), ['deletion', 'non_fast_forward', 'pull_request', 'required_status_checks']);
  assert.deepEqual(protection.rules.find((x) => x.type === 'pull_request').parameters, { required_approving_review_count: 0, dismiss_stale_reviews_on_push: false, require_code_owner_review: false, require_last_push_approval: false, required_review_thread_resolution: false });
  assert.deepEqual(protection.rules.find((x) => x.type === 'required_status_checks').parameters, { strict_required_status_checks_policy: false, required_status_checks: [{ context: 'baseline / gate', integration_id: ACTIONS_APP_ID }] });
  // review: the approvals, bypassed only by organization owners through a pull request.
  const review = r.rulesets.find((x) => x.name === NAMES.review);
  assert.equal(review.enforcement, 'active');
  assert.deepEqual(review.bypass_actors, [...REVIEW_BYPASS]);
  assert.deepEqual(review.conditions, { ref_name: { include: ['~DEFAULT_BRANCH'], exclude: [] } });
  assert.deepEqual(review.rules, [{ type: 'pull_request', parameters: { required_approving_review_count: 1, dismiss_stale_reviews_on_push: true, require_code_owner_review: true, require_last_push_approval: true, required_review_thread_resolution: false } }]);
  // Release tags: no update, force push or deletion; creation stays possible.
  const tags = r.rulesets.find((x) => x.name === NAMES.tags);
  assert.equal(tags.target, 'tag');
  assert.deepEqual(tags.bypass_actors, []);
  assert.deepEqual(tags.conditions.ref_name.include, ['refs/tags/v*']);
  assert.deepEqual(tags.rules, [{ type: 'deletion' }, { type: 'non_fast_forward' }, { type: 'update', parameters: { update_allows_fetch_and_merge: false } }]);
  // The minimal protection of the other repository; its Actions and security settings stay.
  assert.deepEqual(repo(PUB).rulesets[0].rules, [{ type: 'deletion' }, { type: 'non_fast_forward' }]);
  assert.deepEqual(repo(PUB).rulesets[0].conditions, { ref_name: { include: ['~DEFAULT_BRANCH'], exclude: [] } });
  assert.ok(writes().filter((w) => w.path.includes(PUB)).every((w) => w.path === `/repos/${ORG}/${PUB}/rulesets`));
  assert.match(run.stdout, /after the changes:/);

  api.state.requests = [];
  for (const args of [FIRST, RULESETS]) {
    const second = await script(args);
    assert.equal(second.code, 0, second.stderr);
    assert.match(second.stdout, /nothing to change in stage/);
  }
  assert.deepEqual(writes(), []);
  // Nothing differs any more, but the manual rows (2FA, token policies, the note) are not verified: the check is not green.
  const check = await script(['--check']);
  assert.equal(check.code, 3, check.stderr);
  assert.doesNotMatch(check.stdout, /\| differs$/m);
  assert.match(check.stdout, /^NOT ALL VERIFIED: 0 differ, \d+ manual or unverifiable; a manual row \(2FA, token policies, CODEOWNERS\)/m);
});

test('--check exits 0 only when every row is ok or info', async () => {
  const { file } = configFile('no-manual.json', (cfg) => { delete cfg.repositories[1].manual; });
  for (const args of [FIRST, RULESETS]) assert.equal((await script(args)).code, 0);
  api.state.w.org.two_factor_requirement_enabled = true;
  // The token policies have no REST API: a manual row stays, so even a fully hardened organization exits 3.
  const check = await script(['--check'], { config: file });
  assert.equal(check.code, 3);
  assert.equal(check.stdout.split('\n').filter((l) => / \| manual$/.test(l)).length, 3);
  assert.match(summary([{ status: 'ok' }, { status: 'info' }]), /all settings as the target/);
});

test('every repository with "settings" gets its own settings; one without gets none', async () => {
  const { file } = configFile('two-settings.json', (cfg) => {
    cfg.repositories.push({ name: 'example-lib', id: 2003, settings: true, rulesets: { minimal: { name: 'lib-main', bypassActors: [] } } });
  });
  api.state.w.repos.set('example-lib', repoState('example-lib', 2003, { isPrivate: true }));
  const run = await script(['--only', 'actions', '--only', 'repository', '--yes'], { config: file });
  assert.equal(run.code, 0, run.stderr);
  const sent = writes().map((w) => `${w.method} ${w.path}`);
  assert.ok(sent.includes(`PATCH /repos/${ORG}/example-lib`));
  assert.ok(sent.includes(`PUT /repos/${ORG}/example-lib/actions/permissions/fork-pr-workflows-private-repos`));
  assert.ok(sent.includes(`PUT /repos/${FULL}/actions/permissions/fork-pr-contributor-approval`));
  assert.ok(!sent.some((s) => s.includes(`/${PUB}`)));
  assert.deepEqual(repo('example-lib').permissions, ACTIONS_BODY);
  assert.deepEqual(repo('example-lib').selected, selectedActionsBody(CFG));
});

test('an applying run needs --only; rulesets never with actions; org only when named', async () => {
  for (const args of [[], ['--yes'], ['--only', 'rulesets', '--only', 'actions', '--yes'], ['--only', 'actions', '--only', 'rulesets'], ['--only', 'everything'], ['--only', 'actions', '--only', 'actions'], ['--only']]) {
    const run = await script(args);
    assert.equal(run.code, 2, JSON.stringify(args));
    assert.match(run.stderr, /usage:|never runs together/);
  }
  assert.deepEqual(ghCalls(), []);
  assert.deepEqual(writes(), []);
  const run = await script(['--only', 'actions', '--yes']);
  assert.equal(run.code, 0, run.stderr);
  assert.ok(writes().length > 0);
  assert.ok(writes().every((w) => stageOf(w.method, w.path) === 'actions'), 'only the stage actions');
  assert.ok(!writes().some((w) => w.path.startsWith('/orgs/')), 'the organization only with --only org');
  assert.match(run.stdout, /not in this run \(other stages\): .*workflow token permissions \[org\]/);
  const org = await script(['--only', 'org', '--yes']);
  assert.equal(org.code, 0, org.stderr);
  assert.match(org.stdout, new RegExp(`the stage org changes the default of every repository of ${ORG}`));
  assert.deepEqual(writes().filter((w) => w.path.startsWith('/orgs/')).map((w) => w.path), [`/orgs/${ORG}/actions/permissions/workflow`]);
});

test('parseArgs and stageOf: the configuration, the modes, the stages and their paths', () => {
  assert.deepEqual([...STAGES], ['actions', 'repository', 'rulesets', 'org']);
  assert.deepEqual(parseArgs(['--config', 'c.json', '--only', 'repository', '--only', 'rulesets', '--yes']), { mode: 'apply', yes: true, stages: new Set(['repository', 'rulesets']), config: 'c.json' });
  assert.deepEqual(parseArgs(['--check', '--config', 'c.json']), { mode: 'check', yes: false, stages: new Set(), config: 'c.json' });
  assert.deepEqual(parseArgs(['--config', 'c.json', '--check-workflows', '.github/workflows']), { mode: 'workflows', yes: false, stages: new Set(), config: 'c.json', workflows: '.github/workflows' });
  assert.match(parseArgs(['--check']).error, /there is no default/);
  for (const bad of [['--config', 'c.json', '--config', 'd.json', '--check'], ['--config', '--check'], ['--config'], ['--config', 'c.json', '--check-workflows'], ['--config', 'c.json', '--check-workflows', 'x', '--yes']]) {
    assert.ok(parseArgs(bad).error, JSON.stringify(bad));
  }
  assert.ok(parseArgs(['--config', 'c.json', '--only', 'rulesets', '--only', 'actions']).error);
  assert.ok(parseArgs(['--config', 'c.json', '--check', '--only', 'actions']).error);
  assert.equal(stageOf('PUT', `/orgs/${ORG}/actions/permissions/workflow`), 'org');
  assert.equal(stageOf('PUT', `/repos/${FULL}/actions/permissions/selected-actions`), 'actions');
  assert.equal(stageOf('PATCH', `/repos/${FULL}`), 'repository');
  assert.equal(stageOf('PUT', `/repos/${FULL}/rulesets/3`), 'rulesets');
  assert.equal(stageOf('POST', `/repos/${FULL}/rulesets`), 'rulesets');
  assert.match(summary([{ status: 'ok' }, { status: 'manual' }]), /NOT ALL VERIFIED: 0 differ, 1 manual/);
});

test('without --yes the run applies only after the full name of the first repository is typed', async () => {
  for (const typed of ['', 'yes\n', `${ORG}/${PUB}\n`, `${ORG}\n`]) {
    const run = await script(['--only', 'actions'], { input: typed });
    assert.equal(run.code, 1, run.stderr);
    assert.match(run.stderr, /not confirmed; nothing changed/);
    assert.deepEqual(writes(), [], `typed ${JSON.stringify(typed)}`);
  }
  const run = await script(['--only', 'actions'], { input: `${FULL}\n` });
  assert.equal(run.code, 0, run.stderr);
  assert.match(run.stderr, new RegExp(`type ${FULL} to apply these 4 changes`));
  assert.equal(writes().length, 4);
});

test('a private repository gets the private fork setting; a public one the contributor approval', async () => {
  repo().private = true;
  const run = await script(['--only', 'actions', '--yes']);
  assert.equal(run.code, 0, run.stderr);
  assert.ok(writes().some((w) => w.path === `/repos/${FULL}/actions/permissions/fork-pr-workflows-private-repos`));
  assert.ok(!api.state.requests.some((w) => w.path.endsWith('fork-pr-contributor-approval')));
  assert.deepEqual(repo().forkPrivate, { ...FORK_PRIVATE_BODY, require_approval_for_fork_pr_workflows: false });
  assert.ok(!('require_approval_for_fork_pr_workflows' in FORK_PRIVATE_BODY), 'the approval field is never sent');
  // The read back after the write: the row is ok although GitHub keeps the approval false; a second run writes nothing.
  assert.match(rowOf(run.stdout.split('after the changes:')[1], `${REPO}: workflows of fork pull requests`), /"require_approval_for_fork_pr_workflows":false.* not compared: .*\| ok$/);
  api.state.requests = [];
  const second = await script(['--only', 'actions', '--yes']);
  assert.equal(second.code, 0, second.stderr);
  assert.deepEqual(writes(), []);
});

// The read-backs of an owner's real run of 25 Dec 2026, exactly as GitHub answered.
const OBSERVED_FORK_PRIVATE = { run_workflows_from_fork_pull_requests: false, send_write_tokens_to_workflows: false, send_secrets_and_variables: false, require_approval_for_fork_pr_workflows: false };

test('read-back: the private fork setting read back with the approval false is ok, and an applying run writes nothing to it', async () => {
  repo().private = true;
  repo().forkPrivate = { ...OBSERVED_FORK_PRIVATE };
  const check = await script(['--check']);
  assert.deepEqual(writes(), []);
  const row = rowOf(check.stdout, `${REPO}: workflows of fork pull requests`);
  assert.match(row, /^[^|]+\| \{"run_workflows_from_fork_pull_requests":false,"send_write_tokens_to_workflows":false,"send_secrets_and_variables":false,"require_approval_for_fork_pr_workflows":false\} \|/);
  assert.match(row, /\| ok$/);
  const run = await script(['--only', 'actions', '--yes']);
  assert.equal(run.code, 0, run.stderr);
  assert.ok(!writes().some((w) => w.path.endsWith('fork-pr-workflows-private-repos')), 'no write to the fork setting');
  assert.deepEqual(repo().forkPrivate, OBSERVED_FORK_PRIVATE);
  // The meaning stays: runs from forks on, a write token or the secrets are still a difference.
  for (const field of ['run_workflows_from_fork_pull_requests', 'send_write_tokens_to_workflows', 'send_secrets_and_variables']) {
    repo().forkPrivate = { ...OBSERVED_FORK_PRIVATE, [field]: true };
    const differs = await script(['--check']);
    assert.match(rowOf(differs.stdout, `${REPO}: workflows of fork pull requests`), /\| differs$/, field);
  }
});

test('read-back: a tag ruleset read back with the update rule without parameters is ok, and an applying run writes nothing', async () => {
  const created = rulesetBody(CFG, REPO, 'tags', null, ACTIONS_APP_ID);
  for (const update of [{ type: 'update' }, { type: 'update', parameters: {} }, { type: 'update', parameters: { update_allows_fetch_and_merge: false } }]) {
    api.state.requests = [];
    repo().rulesets = [{ id: 91, ...clone(created), rules: [{ type: 'deletion' }, { type: 'non_fast_forward' }, update] }];
    // The fake answers {update_allows_fetch_and_merge: false} without parameters, as GitHub did; the other two as stored.
    const stored = repo().rulesets[0];
    const check = await script(['--check']);
    assert.deepEqual(writes(), []);
    assert.match(rowOf(check.stdout, `${REPO}: ruleset "${NAMES.tags}"`), /\| as the target \|.*\| ok$/, JSON.stringify(update));
    const run = await script(RULESETS);
    assert.equal(run.code, 0, run.stderr);
    assert.ok(!writes().some((w) => w.path === `/repos/${FULL}/rulesets/91`), `no write to the tag ruleset for ${JSON.stringify(update)}`);
    assert.deepEqual(stored.rules[2], update);
  }
  // The guard agrees: a PUT of the target over the ruleset read back is refused as already the target.
  const readBack = { id: 91, ...clone(created), rules: [{ type: 'deletion' }, { type: 'non_fast_forward' }, { type: 'update' }] };
  const ids = { mode: 'apply', sent: new Set(), stages: new Set(['rulesets']), read: new Map(), checkAppId: ACTIONS_APP_ID, repos: {}, rulesets: { [`${REPO}/tags`]: readBack } };
  assert.match(writeAllowed('PUT', `/repos/${FULL}/rulesets/91`, rulesetBody(CFG, REPO, 'tags', readBack, ACTIONS_APP_ID), ids, CFG), /already as the target/);
  // An update rule that lets a tag pull from upstream is still a difference.
  repo().rulesets = [{ id: 91, ...clone(created), rules: [{ type: 'deletion' }, { type: 'non_fast_forward' }, { type: 'update', parameters: { update_allows_fetch_and_merge: true } }] }];
  const differs = await script(['--check']);
  assert.match(rowOf(differs.stdout, `${REPO}: ruleset "${NAMES.tags}"`), /update \{"update_allows_fetch_and_merge":true\}.*\| differs$/);
  // A ruleset without the update rule is a difference too.
  repo().rulesets = [{ id: 91, ...clone(created), rules: [{ type: 'deletion' }, { type: 'non_fast_forward' }] }];
  const missing = await script(['--check']);
  assert.match(rowOf(missing.stdout, `${REPO}: ruleset "${NAMES.tags}"`), /\| differs$/);
});

test('existing weaker rulesets are updated in place: no rule removed, a stricter count kept, bypass set as configured', async () => {
  repo().rulesets.push({
    id: 77,
    name: NAMES.protection,
    target: 'branch',
    enforcement: 'evaluate',
    bypass_actors: [{ actor_id: 5, actor_type: 'Integration', bypass_mode: 'always' }],
    conditions: { ref_name: { include: ['~DEFAULT_BRANCH'], exclude: ['refs/heads/main'] } },
    rules: [
      { type: 'pull_request', parameters: { required_approving_review_count: 0, dismiss_stale_reviews_on_push: false, require_code_owner_review: false, require_last_push_approval: false, required_review_thread_resolution: false, allowed_merge_methods: ['squash'] } },
      { type: 'required_status_checks', parameters: { strict_required_status_checks_policy: true, required_status_checks: [{ context: 'other' }, { context: 'baseline / gate' }] } },
      { type: 'required_signatures' },
    ],
  }, {
    id: 78,
    name: NAMES.review,
    target: 'branch',
    enforcement: 'active',
    bypass_actors: [{ actor_id: 5, actor_type: 'Integration', bypass_mode: 'always' }, { actor_id: null, actor_type: 'OrganizationAdmin', bypass_mode: 'always' }],
    conditions: { ref_name: { include: ['~DEFAULT_BRANCH'], exclude: [] } },
    rules: [{ type: 'pull_request', parameters: { required_approving_review_count: 2, dismiss_stale_reviews_on_push: false, require_code_owner_review: false, require_last_push_approval: false, required_review_thread_resolution: true } }],
  });
  const run = await script(RULESETS);
  assert.equal(run.code, 0, run.stderr);
  assert.equal(writes().filter((w) => w.path === `/repos/${FULL}/rulesets/77`).length, 1);
  assert.equal(writes().filter((w) => w.path === `/repos/${FULL}/rulesets/78`).length, 1);
  assert.equal(writes().filter((w) => w.method === 'DELETE').length, 0);
  const protection = repo().rulesets.find((x) => x.id === 77);
  assert.equal(protection.enforcement, 'active');
  assert.deepEqual(protection.bypass_actors, []);
  assert.deepEqual(protection.conditions.ref_name.exclude, []);
  assert.ok(protection.rules.some((x) => x.type === 'required_signatures'));
  assert.deepEqual(protection.rules.find((x) => x.type === 'pull_request').parameters.allowed_merge_methods, ['squash']);
  const checks = protection.rules.find((x) => x.type === 'required_status_checks').parameters;
  assert.equal(checks.strict_required_status_checks_policy, true);
  assert.deepEqual(checks.required_status_checks, [{ context: 'other' }, { context: 'baseline / gate', integration_id: ACTIONS_APP_ID }]);
  const review = repo().rulesets.find((x) => x.id === 78);
  assert.deepEqual(review.bypass_actors, [...REVIEW_BYPASS]);
  const pr = review.rules[0].parameters;
  assert.equal(pr.required_approving_review_count, 2);
  assert.equal(pr.required_review_thread_resolution, true);
  assert.equal(pr.require_last_push_approval, true);
  assert.equal(pr.require_code_owner_review, true);
  // GitHub answers a number as actor_id of OrganizationAdmin (the fake does): the next run still changes nothing.
  api.state.requests = [];
  const second = await script(RULESETS);
  assert.equal(second.code, 0, second.stderr);
  assert.deepEqual(writes(), []);
});

test('an existing stricter protection ruleset keeps every stricter value; only the missing parts are added', async () => {
  const strict = { required_approving_review_count: 2, dismiss_stale_reviews_on_push: true, require_code_owner_review: true, require_last_push_approval: true, required_review_thread_resolution: true, allowed_merge_methods: ['squash'] };
  repo().rulesets.push({
    id: 80,
    name: NAMES.protection,
    target: 'branch',
    enforcement: 'active',
    bypass_actors: [],
    conditions: { ref_name: { include: ['~DEFAULT_BRANCH', 'refs/heads/release'], exclude: [] } },
    rules: [
      { type: 'pull_request', parameters: { ...strict } },
      { type: 'required_status_checks', parameters: { strict_required_status_checks_policy: true, do_not_enforce_on_create: false, required_status_checks: [{ context: 'unit', integration_id: 1 }, { context: 'e2e' }] } },
      { type: 'deletion' },
    ],
  });
  const run = await script(RULESETS);
  assert.equal(run.code, 0, run.stderr);
  const protection = repo().rulesets.find((x) => x.id === 80);
  assert.deepEqual(protection.rules.find((x) => x.type === 'pull_request').parameters, strict);
  assert.deepEqual(protection.rules.find((x) => x.type === 'required_status_checks').parameters, { strict_required_status_checks_policy: true, do_not_enforce_on_create: false, required_status_checks: [{ context: 'unit', integration_id: 1 }, { context: 'e2e' }, { context: 'baseline / gate', integration_id: ACTIONS_APP_ID }] });
  assert.ok(protection.rules.some((x) => x.type === 'non_fast_forward'));
  assert.deepEqual(protection.conditions.ref_name.include, ['~DEFAULT_BRANCH', 'refs/heads/release']);
  // The pure function agrees for every ruleset: a target built over itself does not change.
  for (const kind of ['protection', 'review']) {
    const current = { rules: [{ type: 'pull_request', parameters: { ...strict, required_approving_review_count: 5 } }] };
    const pr = rulesetBody(CFG, REPO, kind, current, ACTIONS_APP_ID).rules.find((x) => x.type === 'pull_request').parameters;
    assert.deepEqual(pr, { ...strict, required_approving_review_count: 5 }, kind);
  }
});

test('with a second reviewer the configuration empties the bypass of the review ruleset, and the run removes it', async () => {
  await script(RULESETS);
  assert.deepEqual(repo().rulesets.find((x) => x.name === NAMES.review).bypass_actors, [...REVIEW_BYPASS]);
  const { file, cfg } = configFile('two-reviewers.json', (c) => { c.repositories[0].rulesets.review.bypassActors = []; });
  assert.deepEqual(configProblems(cfg), []);
  api.state.requests = [];
  const run = await script(RULESETS, { config: file });
  assert.equal(run.code, 0, run.stderr);
  assert.deepEqual(writes().map((w) => w.method), ['PUT']);
  assert.deepEqual(repo().rulesets.find((x) => x.name === NAMES.review).bypass_actors, []);
});

test('a signed-in account other than the configured code owner is a manual row', async () => {
  const run = await script(['--check']);
  assert.equal(rowOf(run.stdout, `${REPO}: code owner`), undefined);
  api.state.w.login = 'someone-else';
  const other = await script(['--check']);
  assert.match(rowOf(other.stdout, `${REPO}: code owner`), /signed in as someone-else .*\| manual$/);
  // A CODEOWNERS that lacks a path or names another owner is a manual row; a missing file too.
  repo().files.set('.github/CODEOWNERS', Buffer.from(`/.github/workflows/ @someone-else\n`));
  const wrong = await script(['--check']);
  assert.match(rowOf(wrong.stdout, `${REPO}: .github/CODEOWNERS on main`), /owned by @someone-else; \/\.github\/CODEOWNERS missing .*\| manual$/);
  repo().files.delete('.github/CODEOWNERS');
  const missing = await script(['--check']);
  assert.match(rowOf(missing.stdout, `${REPO}: .github/CODEOWNERS on main`), /\| missing \|.*\| manual$/);
});

test('a repository without "settings" that cannot be read is an unreadable row; one with "settings" refuses the run', async () => {
  api.state.fail[`GET /repos/${ORG}/${PUB}`] = 404;
  const run = await script(['--check']);
  assert.equal(run.code, 3, run.stderr);
  assert.match(rowOf(run.stdout, `${PUB}: repository`), /HTTP 404.*\| unreadable$/);
  assert.equal(rowOf(run.stdout, `${PUB}: ruleset "${NAMES.minimal}"`), undefined);
  assert.equal(rowOf(run.stdout, `${PUB}: pull request required`), undefined);
  api.state.fail = { [`GET /repos/${FULL}`]: 404 };
  const refused = await script(['--check']);
  assert.equal(refused.code, 1);
  assert.match(refused.stderr, new RegExp(`the repository ${FULL}: HTTP 404.*refused`));
});

test('a change GitHub refuses (plan) is reported, the others are applied, the run fails', async () => {
  api.state.rulesetsUnavailable = true;
  api.state.secretScanningUnavailable = true;
  const run = await script(['--only', 'repository', '--only', 'rulesets', '--yes']);
  assert.equal(run.code, 1);
  assertClean(run);
  assert.match(run.stderr, /FAILED: .*ruleset.*HTTP 403.*plan limit/);
  assert.match(run.stderr, /FAILED: .*secret scanning.*HTTP 422/);
  // Each refused change was tried: the refusal of one does not stop the others.
  assert.equal(writes().filter((w) => w.method === 'POST').length, 4);
});

test('a failed Actions policy skips the allowed actions that wait for it', async () => {
  api.state.fail[`PUT /repos/${FULL}/actions/permissions`] = 500;
  const run = await script(['--only', 'actions', '--yes']);
  assert.equal(run.code, 1);
  assertClean(run);
  assert.match(run.stderr, /skipped: .*allowed actions/);
  assert.ok(!writes().some((w) => w.path.endsWith('/selected-actions')));
});

test('a lost answer stops the run at once and says the write may have taken effect', async () => {
  api.state.hang = `PATCH /repos/${FULL}`;
  const run = await script(['--only', 'repository', '--yes']);
  assert.equal(run.code, 1);
  assert.match(run.stderr, /MAY have taken effect/);
  assert.equal(writes().at(-1).method, 'PATCH');
});

test('refusals before any write: not an owner, wrong organization id, wrong repository id, missing scope', async () => {
  api.state.w.membership.role = 'member';
  let run = await script(FIRST);
  assert.equal(run.code, 1);
  assert.match(run.stderr, /not an active owner/);
  assert.deepEqual(writes(), []);

  api.state.w = world();
  api.state.w.org.id = 1;
  run = await script(['--check']);
  assert.equal(run.code, 1);
  assert.match(run.stderr, /answers id 1, not/);

  api.state.w = world();
  repo().id = 2;
  run = await script(FIRST);
  assert.equal(run.code, 1);
  assert.match(run.stderr, /answers id 2/);
  assert.deepEqual(writes(), []);

  api.state.w = world();
  repo(PUB).id = 3;
  run = await script(RULESETS);
  assert.equal(run.code, 1);
  assert.match(run.stderr, new RegExp(`${PUB} answers id 3`));
  assert.deepEqual(writes(), []);

  api.state.w = world();
  api.state.w.scopes = 'repo, workflow';
  run = await script(['--only', 'org', '--yes']);
  assert.equal(run.code, 1);
  assert.match(run.stderr, /lacks the scope\(s\) admin:org/);
  assert.deepEqual(writes(), []);
  // The repository's own stages need no admin:org.
  run = await script(['--only', 'actions', '--yes']);
  assert.equal(run.code, 0, run.stderr);
});

test('GitHub errors print the message with the token replaced; gh is the only source of the token', async () => {
  api.state.fail[`GET /orgs/${ORG}`] = 403;
  const run = await script(['--check']);
  assert.equal(run.code, 1);
  assertClean(run);
  assert.match(run.stderr, /denied for \[hidden\]/);
});

test('the override may be only http://127.0.0.1:<port>; bad arguments and configurations are refused; no other host is contacted', async () => {
  for (const base of ['http://localhost:1', 'https://127.0.0.1:1', 'http://127.0.0.1:1/x', 'http://api.github.com']) {
    const run = await script(['--check'], { env: { GITHUB_HARDENING_TEST_BASE_URL: base } });
    assert.equal(run.code, 1);
    assert.match(run.stderr, /override may only be/);
  }
  for (const args of [['--check', '--yes'], ['--delete'], ['--yes', '--yes'], ['--only', 'actions', '--yes', '--yes']]) {
    const run = await script(args);
    assert.equal(run.code, 2);
    assert.match(run.stderr, /usage:/);
  }
  const noConfig = await script(['--check'], { config: null });
  assert.equal(noConfig.code, 2);
  assert.match(noConfig.stderr, /there is no default/);
  const { file } = configFile('invalid.json', (cfg) => { cfg.repositories[1].rulesets.minimal.bypassActors = [...REVIEW_BYPASS]; });
  const invalid = await script(['--check'], { config: file });
  assert.equal(invalid.code, 1);
  assert.match(invalid.stderr, /is invalid: .*minimal\.bypassActors must be empty/);
  assert.deepEqual(ghCalls(), []);
  const run = await script(FIRST);
  assert.equal(run.code, 0, run.stderr);
  const seen = readFileSync(join(dir, 'connections'), 'utf8').trim().split('\n');
  assert.deepEqual([...new Set(seen)], ['127.0.0.1']);
});

// --- the write guard -----------------------------------------------------------------------------------------------

function idsAllDiffer(stages = ['actions', 'repository', 'org']) {
  const read = new Map(['org.workflow', ...['workflow', 'actions', 'selectedActions', 'fork', 'security'].map((k) => `${REPO}:${k}`)].map((k) => [k, 'differs']));
  return {
    mode: 'apply',
    sent: new Set(),
    stages: new Set(stages),
    read,
    repos: { [REPO]: { private: false, actionsEnabled: true, allowedSelected: true } },
    checkAppId: ACTIONS_APP_ID,
    rulesets: { [`${REPO}/protection`]: null, [`${REPO}/review`]: null, [`${REPO}/tags`]: null, [`${PUB}/minimal`]: { id: 9, ...rulesetBody(CFG, PUB, 'minimal', null, ACTIONS_APP_ID), enforcement: 'disabled' } },
  };
}
const withRepo = (ids, values) => ({ ...ids, repos: { [REPO]: { ...ids.repos[REPO], ...values } } });

test('the write guard allows the exact shapes and refuses everything else', () => {
  const R = `/repos/${FULL}`;
  const P = `/repos/${ORG}/${PUB}`;
  // Without explicit ids each request is judged in a run of its own stage.
  const own = (m, p) => idsAllDiffer([stageOf(m, p)].filter(Boolean));
  const ok = (m, p, b, ids = own(m, p)) => assert.equal(writeAllowed(m, p, b, ids, CFG), null, `${m} ${p}`);
  const no = (m, p, b, re, ids = own(m, p)) => assert.match(String(writeAllowed(m, p, b, ids, CFG)), re, `${m} ${p}`);
  const RS = ['rulesets'];
  ok('PUT', `/orgs/${ORG}/actions/permissions/workflow`, { ...WORKFLOW_BODY });
  ok('PUT', `${R}/actions/permissions/workflow`, { ...WORKFLOW_BODY });
  ok('PUT', `${R}/actions/permissions`, { ...ACTIONS_BODY });
  ok('PUT', `${R}/actions/permissions/selected-actions`, selectedActionsBody(CFG));
  ok('PUT', `${R}/actions/permissions/fork-pr-contributor-approval`, { ...FORK_PUBLIC_BODY });
  ok('PATCH', R, clone(SECURITY_BODY));
  ok('POST', `${R}/rulesets`, rulesetBody(CFG, REPO, 'protection', null, ACTIONS_APP_ID));
  ok('POST', `${R}/rulesets`, rulesetBody(CFG, REPO, 'review', null, ACTIONS_APP_ID));
  ok('POST', `${R}/rulesets`, rulesetBody(CFG, REPO, 'tags', null, ACTIONS_APP_ID));
  const ids = idsAllDiffer(RS);
  ok('PUT', `${P}/rulesets/9`, rulesetBody(CFG, PUB, 'minimal', ids.rulesets[`${PUB}/minimal`], ACTIONS_APP_ID), ids);

  // Methods, paths and repositories outside the list; the settings of a repository without "settings".
  no('DELETE', `${R}/rulesets/9`, undefined, /not a shape/);
  no('DELETE', R, undefined, /not a shape/);
  no('PUT', `/repos/${ORG}/bystander/actions/permissions/workflow`, { ...WORKFLOW_BODY }, /not a shape/);
  no('PUT', `${P}/actions/permissions/workflow`, { ...WORKFLOW_BODY }, /not a shape/);
  no('PATCH', P, clone(SECURITY_BODY), /not a shape/);
  no('POST', `/repos/${ORG}/bystander/rulesets`, rulesetBody(CFG, REPO, 'protection', null, ACTIONS_APP_ID), /does not belong to bystander/);
  no('POST', `/repos/other-org/${REPO}/rulesets`, rulesetBody(CFG, REPO, 'protection', null, ACTIONS_APP_ID), /not the configured organization/);
  no('POST', `${P}/rulesets`, rulesetBody(CFG, REPO, 'protection', null, ACTIONS_APP_ID), /does not belong to/);
  no('PUT', `/repos/other-org/${REPO}/actions/permissions/workflow`, { ...WORKFLOW_BODY }, /not a shape/);
  no('PUT', `${R}/actions/permissions/workflow?x=1`, { ...WORKFLOW_BODY }, /not a plain path/);
  no('PUT', `${R}/../bystander/actions/permissions/workflow`, { ...WORKFLOW_BODY }, /not a plain path/);
  no('PUT', `/orgs/${ORG}/members/someone`, { role: 'admin' }, /not a shape/);
  no('PATCH', `/orgs/${ORG}`, { two_factor_requirement_enabled: true }, /not a shape/);
  no('PUT', `${R}/collaborators/x`, {}, /not a shape/);
  no('PUT', `${R}/contents/.github/CODEOWNERS`, { message: 'x', content: '' }, /not a shape/);

  // Bodies other than the target.
  no('PUT', `${R}/actions/permissions/workflow`, { default_workflow_permissions: 'write', can_approve_pull_request_reviews: false }, /not exactly/);
  no('PUT', `${R}/actions/permissions/workflow`, { ...WORKFLOW_BODY, extra: 1 }, /not exactly/);
  no('PUT', `${R}/actions/permissions`, { enabled: false, allowed_actions: 'selected', sha_pinning_required: true }, /not exactly/);
  no('PUT', `${R}/actions/permissions/selected-actions`, { ...selectedActionsBody(CFG), verified_allowed: true }, /not exactly/);
  no('PATCH', R, { private: false }, /not exactly/);
  no('PATCH', R, { ...clone(SECURITY_BODY), private: true }, /not exactly/);
  const withBypass = rulesetBody(CFG, REPO, 'protection', null, ACTIONS_APP_ID);
  withBypass.bypass_actors = [{ actor_id: 1, actor_type: 'Integration', bypass_mode: 'always' }];
  no('POST', `${R}/rulesets`, withBypass, /bypass actors/);
  // Independent of the configuration: a bypass outside the review ruleset, or another bypass in it, is refused.
  const loose = clone(CFG);
  loose.repositories[0].rulesets.protection.bypassActors = [...REVIEW_BYPASS];
  loose.repositories[0].rulesets.review.bypassActors = [{ actor_id: 5, actor_type: 'Integration', bypass_mode: 'always' }];
  assert.match(String(writeAllowed('POST', `${R}/rulesets`, rulesetBody(loose, REPO, 'protection', null, ACTIONS_APP_ID), idsAllDiffer(RS), loose)), /may have no bypass/);
  assert.match(String(writeAllowed('POST', `${R}/rulesets`, rulesetBody(loose, REPO, 'review', null, ACTIONS_APP_ID), idsAllDiffer(RS), loose)), /only organization owners/);
  assert.ok(configProblems(loose).length >= 2);
  const tagsCreation = rulesetBody(CFG, REPO, 'tags', null, ACTIONS_APP_ID);
  tagsCreation.rules = [{ type: 'creation' }, ...tagsCreation.rules];
  no('POST', `${R}/rulesets`, tagsCreation, /not exactly the target/);
  const evaluate = { ...rulesetBody(CFG, REPO, 'protection', null, ACTIONS_APP_ID), enforcement: 'evaluate' };
  no('POST', `${R}/rulesets`, evaluate, /active/);
  const fewer = rulesetBody(CFG, REPO, 'protection', null, ACTIONS_APP_ID);
  fewer.rules = fewer.rules.filter((x) => x.type !== 'pull_request');
  no('POST', `${R}/rulesets`, fewer, /every rule/);
  const otherCheck = rulesetBody(CFG, REPO, 'protection', null, 1);
  no('POST', `${R}/rulesets`, otherCheck, /not exactly the target/);
  no('POST', `${R}/rulesets`, { ...rulesetBody(CFG, REPO, 'protection', null, ACTIONS_APP_ID), name: 'other' }, /names no ruleset/);

  // State: mode, what was read, what exists, what was already sent.
  no('PUT', `${R}/actions/permissions/workflow`, { ...WORKFLOW_BODY }, /mode read/, { ...idsAllDiffer(), mode: 'read' });
  no('PUT', `${R}/actions/permissions/workflow`, { ...WORKFLOW_BODY }, /did not read/, { ...idsAllDiffer(), read: new Map() });
  no('PUT', `${R}/actions/permissions/workflow`, { ...WORKFLOW_BODY }, /already as the target/, { ...idsAllDiffer(), read: new Map([[`${REPO}:workflow`, 'ok']]) });
  no('PUT', `${R}/actions/permissions`, { ...ACTIONS_BODY }, /does not enable Actions/, withRepo(idsAllDiffer(), { actionsEnabled: false }));
  no('PUT', `${R}/actions/permissions`, { ...ACTIONS_BODY }, /does not enable Actions/, { ...idsAllDiffer(), repos: {} });
  no('PUT', `${R}/actions/permissions/selected-actions`, selectedActionsBody(CFG), /not selected/, withRepo(idsAllDiffer(), { allowedSelected: false }));
  no('PUT', `${R}/actions/permissions/fork-pr-workflows-private-repos`, { ...FORK_PRIVATE_BODY }, /as private/);
  no('PUT', `${R}/actions/permissions/fork-pr-contributor-approval`, { ...FORK_PUBLIC_BODY }, /as public/, withRepo(idsAllDiffer(), { private: true }));
  no('POST', `${P}/rulesets`, rulesetBody(CFG, PUB, 'minimal', null, ACTIONS_APP_ID), /exists; it is updated/);
  no('PUT', `${P}/rulesets/10`, rulesetBody(CFG, PUB, 'minimal', idsAllDiffer().rulesets[`${PUB}/minimal`], ACTIONS_APP_ID), /not the ruleset this run found/);
  no('PUT', `${R}/rulesets/9`, rulesetBody(CFG, REPO, 'protection', null, ACTIONS_APP_ID), /not the ruleset this run found/);
  no('POST', `${R}/rulesets`, rulesetBody(CFG, REPO, 'protection', null, ACTIONS_APP_ID), /did not read/, { ...idsAllDiffer(RS), rulesets: {} });
  no('POST', `${R}/rulesets`, rulesetBody(CFG, REPO, 'protection', null, ACTIONS_APP_ID), /did not resolve the App/, { ...idsAllDiffer(RS), checkAppId: null });
  // A stage the run does not name, and rulesets together with actions, are refused also inside the guard.
  no('PUT', `${R}/actions/permissions/workflow`, { ...WORKFLOW_BODY }, /stage actions is not named/, idsAllDiffer(['repository']));
  no('PUT', `/orgs/${ORG}/actions/permissions/workflow`, { ...WORKFLOW_BODY }, /stage org is not named/, idsAllDiffer(['actions', 'repository']));
  no('PATCH', R, clone(SECURITY_BODY), /never share a run/, idsAllDiffer(['repository', 'rulesets', 'actions']));
  const sentIds = idsAllDiffer();
  sentIds.sent.add(`PATCH ${R}`);
  no('PATCH', R, clone(SECURITY_BODY), /already sent/, sentIds);
});

test('rulesetBody and rulesetNow: a ruleset created from the target compares equal', () => {
  for (const [name, kind] of [[REPO, 'protection'], [REPO, 'review'], [REPO, 'tags'], [PUB, 'minimal']]) {
    const body = rulesetBody(CFG, name, kind, null, ACTIONS_APP_ID);
    const created = { id: 1, source_type: 'Repository', ...clone(body), rules: [...clone(body.rules)].reverse() };
    assert.ok(mod.sameJson(rulesetNow(created), rulesetBody(CFG, name, kind, created, ACTIONS_APP_ID)), kind);
  }
});

test('codeownersProblems: a missing path, a foreign or second owner; none when every path names the configured owner', () => {
  const co = APP.codeowners;
  const lines = (owner) => co.paths.map((p) => `${p} ${owner}`).join('\n');
  assert.deepEqual(codeownersProblems(`# comment\n${lines(`@${LOGIN}`)}\n`, co), []);
  assert.equal(codeownersProblems(lines('@someone-else'), co).length, co.paths.length);
  assert.equal(codeownersProblems(lines(`@${LOGIN} @someone-else`), co).length, co.paths.length);
  assert.match(codeownersProblems(lines(`@${LOGIN}`).split('\n').slice(1).join('\n'), co)[0], /missing/);
});

// --- the configuration ---------------------------------------------------------------------------------------------

test('the example configuration is valid; invalid configurations are named', () => {
  assert.deepEqual(configProblems(CFG), []);
  const problem = (change, re) => {
    const cfg = clone(CFG);
    change(cfg);
    assert.match(configProblems(cfg).join('; '), re);
  };
  problem((c) => { c.allowedActionPatterns = ['actions/checkout@*']; }, /GitHub-owned/);
  problem((c) => { delete c.allowedActionPatterns; }, /allowedActionPatterns must be a list/);
  problem((c) => { c.repositories[0].rulesets.tags.bypassActors = [{ actor_id: null, actor_type: 'OrganizationAdmin', bypass_mode: 'always' }]; }, /tags\.bypassActors must be empty/);
  problem((c) => { c.repositories[0].rulesets.review.bypassActors = [{ actor_id: null, actor_type: 'OrganizationAdmin', bypass_mode: 'always' }]; }, /review\.bypassActors must be \[\] or/);
  problem((c) => { c.repositories[0].rulesets.tags.patterns = ['v*']; }, /refs\/tags/);
  problem((c) => { c.repositories[1].rulesets.minimal.patterns = ['refs/tags/v*']; }, /takes no patterns/);
  problem((c) => { c.repositories[1].rulesets.everything = { name: 'x', bypassActors: [] }; }, /unknown key\(s\) everything/);
  problem((c) => { c.repositories[0].setting = true; }, /unknown key\(s\) setting/);
  problem((c) => { c.repositories[1].name = REPO; }, /own name and id/);
  problem((c) => { c.repositories[1].id = APP.id; }, /own name and id/);
  problem((c) => { c.repositories[0].rulesets.review.name = NAMES.protection; }, /its own name/);
  problem((c) => { c.repositories = []; }, /at least one repository/);
  problem((c) => { delete c.repositories[0].rulesets.protection; }, /review needs protection/);
  problem((c) => { c.repositories[0].codeowners.file = 'OWNERS'; }, /codeowners\.file/);
  problem((c) => { c.repositories[1].manual[0].target = 'a | b'; }, /manual\[0\]\.target/);
  problem((c) => { c.organization.id = 0; }, /organization\.id/);
  problem((c) => { c.requiredCheck.appSlug = 'Not A Slug'; }, /appSlug/);
  // A configuration without "settings" needs no allowed actions.
  const rulesOnly = clone(CFG);
  delete rulesOnly.allowedActionPatterns;
  delete rulesOnly.repositories[0].settings;
  assert.deepEqual(configProblems(rulesOnly), []);
});

// --- the workflows of a consumer (offline) -------------------------------------------------------------------------

test('--check-workflows: every external action allowed and pinned; reusable workflows allowed; offline', async () => {
  rmSync(join(dir, 'repo'), { recursive: true, force: true });
  const wf = join(dir, 'repo', '.github', 'workflows');
  mkdirSync(wf, { recursive: true });
  mkdirSync(join(dir, 'repo', '.github', 'actions', 'local'), { recursive: true });
  writeFileSync(join(dir, 'repo', '.github', 'actions', 'local', 'action.yml'), 'runs:\n  using: composite\n  steps: []\n');
  const sha = 'a'.repeat(40);
  writeFileSync(join(wf, 'good.yml'), [
    'jobs:',
    '  baseline:',
    '    uses: expertni-sluzby/security-baseline/.github/workflows/baseline.yml@v1',
    '  build:',
    '    steps:',
    `      - uses: step-security/harden-runner@${sha} # v2`,
    `      - uses: "actions/checkout@${sha}"`,
    '      - uses: ./.github/actions/local',
    `      - uses: docker://alpine@sha256:${'b'.repeat(64)}`,
  ].join('\n'));
  let run = await script(['--check-workflows', wf], { env: { PATH: '/nonexistent', GITHUB_HARDENING_TEST_BASE_URL: '' } });
  assert.equal(run.code, 0, run.stdout + run.stderr);
  assert.match(run.stdout, /all 5 references allowed and pinned/);
  writeFileSync(join(wf, 'bad.yaml'), [
    'jobs:',
    '  x:',
    '    uses: someone/else/.github/workflows/w.yml@main',
    '    steps:',
    '      - uses: actions/checkout@v7',
    `      - uses: step-security/harden-runner@v2`,
    `      - uses: someone/action@${sha}`,
    '      - uses: docker://alpine:3',
  ].join('\n'));
  run = await script(['--check-workflows', wf], { env: { PATH: '/nonexistent', GITHUB_HARDENING_TEST_BASE_URL: '' } });
  assert.equal(run.code, 3);
  assert.match(run.stdout, /^bad\.yaml \| someone\/else\/\.github\/workflows\/w\.yml@main \| not in allowedActionPatterns$/m);
  assert.match(run.stdout, /^bad\.yaml \| actions\/checkout@v7 \| not pinned to a full commit SHA$/m);
  assert.match(run.stdout, /^bad\.yaml \| step-security\/harden-runner@v2 \| not pinned to a full commit SHA$/m);
  assert.match(run.stdout, /^bad\.yaml \| someone\/action@a+ \| not in allowedActionPatterns$/m);
  assert.match(run.stdout, /^bad\.yaml \| docker:\/\/alpine:3 \| not pinned to a sha256 digest$/m);
  assert.match(run.stdout, /NOT ALL ALLOWED: 5 of 10 references/);
  // No token, no request: the mode reads only files.
  assert.deepEqual(ghCalls(), []);
  assert.deepEqual(api.state.requests, []);
  assert.equal(workflowFindings(wf, CFG).length, 10);
});

test('patternMatches: `*` matches anything, everything else literally', () => {
  const { patternMatches } = mod;
  assert.ok(patternMatches('owner/repo@*', 'owner/repo@0123'));
  assert.ok(patternMatches('owner/*', 'owner/repo/path@v1'));
  assert.ok(patternMatches('owner/repo/.github/workflows/w.yml@v1', 'owner/repo/.github/workflows/w.yml@v1'));
  assert.ok(patternMatches('a*b*c', 'abc'));
  assert.ok(!patternMatches('a*b*c', 'ac'));
  assert.ok(!patternMatches('ab*ba', 'aba'));
  assert.ok(!patternMatches('owner/repo@*', 'owner/repo2@v1'));
  assert.ok(!patternMatches('owner/repo@v1', 'owner/repo@v10'));
  assert.ok(!patternMatches('owner.repo@*', 'ownerXrepo@v1'), 'a dot is a dot');
});

// --- never weakened: an existing ruleset that the configured kind does not fit ------------------------------------

test('an existing ruleset of another target, or one a new bypass would reach, is a manual row and is not written', async () => {
  const strictMain = { target: 'branch', enforcement: 'active', bypass_actors: [], conditions: { ref_name: { include: ['~DEFAULT_BRANCH'], exclude: [] } } };
  const cases = [
    // (a) review names a strict ruleset without bypass that also holds the required check and the history rules:
    // the owner's bypass would reach them.
    [REPO, { id: 70, name: NAMES.review, ...clone(strictMain), rules: [{ type: 'pull_request', parameters: { required_approving_review_count: 1 } }, { type: 'required_status_checks', parameters: { required_status_checks: [{ context: 'baseline / gate' }] } }, { type: 'non_fast_forward' }] }, /would reach its rules other than pull_request/],
    // (b) tags names a branch ruleset.
    [REPO, { id: 71, name: NAMES.tags, ...clone(strictMain), rules: [{ type: 'deletion' }] }, /it is a branch ruleset, tags is a tag ruleset/],
    // (c) minimal names a tag ruleset.
    [PUB, { id: 72, name: NAMES.minimal, ...clone(strictMain), target: 'tag', conditions: { ref_name: { include: ['refs/tags/v*'], exclude: [] } }, rules: [{ type: 'deletion' }] }, /it is a tag ruleset, minimal is a branch ruleset/],
  ];
  for (const [name, ruleset, re] of cases) {
    api.state.w = world();
    repo(name).rulesets = [clone(ruleset)];
    api.state.requests = [];
    const check = await script(['--check']);
    assert.equal(check.code, 3, check.stderr);
    const row = rowOf(check.stdout, `${name}: ruleset "${ruleset.name}"`);
    assert.match(row, new RegExp(`\\| not changed: it cannot become the ruleset .*${re.source}.*name another ruleset in the configuration \\| manual$`));
    // The rest of the table is there: the other rulesets are still compared.
    assert.match(check.stdout, /^NOT ALL VERIFIED/m);
    const run = await script(RULESETS);
    assert.equal(run.code, 1, run.stdout);
    assert.match(run.stderr, new RegExp(`not changed: ${name}: ruleset "${ruleset.name}"`));
    // Every other ruleset is created; the conflicting one is not written.
    assert.ok(!writes().some((w) => w.path.endsWith(`/rulesets/${ruleset.id}`)));
    assert.ok(writes().every((w) => w.body?.name !== ruleset.name));
    assert.equal(writes().length, 3);
    assert.deepEqual(repo(name).rulesets.find((x) => x.id === ruleset.id), ruleset);
  }
  // The guard refuses the same on its own.
  const ids = idsAllDiffer(['rulesets']);
  const branchTags = { id: 71, name: NAMES.tags, ...clone(strictMain), rules: [{ type: 'deletion' }] };
  ids.rulesets[`${REPO}/tags`] = branchTags;
  assert.match(String(writeAllowed('PUT', `/repos/${FULL}/rulesets/71`, rulesetBody(CFG, REPO, 'tags', branchTags, ACTIONS_APP_ID), ids, CFG)), /would be weakened: it is a branch ruleset/);
  const strictReview = clone(cases[0][1]);
  ids.rulesets[`${REPO}/review`] = strictReview;
  assert.match(String(writeAllowed('PUT', `/repos/${FULL}/rulesets/70`, rulesetBody(CFG, REPO, 'review', strictReview, ACTIONS_APP_ID), ids, CFG)), /would be weakened: .*rules other than pull_request/);
  // A review ruleset that holds only pull_request takes the configured bypass; one that has it already keeps it.
  const onlyPr = { ...clone(cases[0][1]), rules: [cases[0][1].rules[0]] };
  assert.equal(mod.rulesetConflict(CFG, REPO, 'review', onlyPr), null);
  assert.equal(mod.rulesetConflict(CFG, REPO, 'review', { ...clone(cases[0][1]), bypass_actors: [{ actor_id: 1, actor_type: 'OrganizationAdmin', bypass_mode: 'always' }] }), null);
});

test('other ref patterns are no conflict: an emptied, named or ~ALL branch list and a new tag pattern are repaired', async () => {
  const target = rulesetBody(CFG, REPO, 'protection', null, ACTIONS_APP_ID);
  for (const [include, expected] of [[[], ['~DEFAULT_BRANCH']], [['refs/heads/main'], ['~DEFAULT_BRANCH', 'refs/heads/main']], [['~ALL'], ['~DEFAULT_BRANCH', '~ALL']]]) {
    api.state.w = world();
    repo().rulesets = [{ id: 60, ...clone(target), conditions: { ref_name: { include, exclude: [] } } }];
    api.state.requests = [];
    const check = await script(['--check']);
    assert.equal(check.code, 3, check.stderr);
    assert.match(rowOf(check.stdout, `${REPO}: ruleset "${NAMES.protection}"`), /conditions .*\| differs$/, JSON.stringify(include));
    const run = await script(RULESETS);
    assert.equal(run.code, 0, run.stderr);
    assert.deepEqual(writes().filter((w) => w.path.endsWith('/rulesets/60')).map((w) => w.method), ['PUT']);
    assert.deepEqual(repo().rulesets[0].conditions.ref_name.include, expected);
  }
  // A configuration that gains a second tag pattern adds it to the existing tag ruleset.
  api.state.w = world();
  repo().rulesets = [{ id: 61, ...clone(rulesetBody(CFG, REPO, 'tags', null, ACTIONS_APP_ID)) }];
  const { file } = configFile('two-tag-patterns.json', (c) => { c.repositories[0].rulesets.tags.patterns = ['refs/tags/v*', 'refs/tags/release-*']; });
  const check = await script(['--check'], { config: file });
  assert.match(rowOf(check.stdout, `${REPO}: ruleset "${NAMES.tags}"`), /\| differs$/);
  api.state.requests = [];
  const run = await script(RULESETS, { config: file });
  assert.equal(run.code, 0, run.stderr);
  assert.deepEqual(repo().rulesets.find((x) => x.id === 61).conditions.ref_name.include, ['refs/tags/v*', 'refs/tags/release-*']);
});

test('the stage of a write follows the shape of the path, not a repository name', () => {
  assert.equal(stageOf('PATCH', `/repos/${ORG}/rulesets`), 'repository');
  assert.equal(stageOf('PATCH', `/repos/${ORG}/permissions`), 'repository');
  assert.equal(stageOf('PUT', `/repos/${ORG}/rulesets/actions/permissions`), 'actions');
  assert.equal(stageOf('PUT', `/repos/${ORG}/rulesets/rulesets/7`), 'rulesets');
  assert.equal(stageOf('PATCH', '/orgs'), null);
  const cfg = clone(CFG);
  cfg.repositories[0].name = 'rulesets';
  const ids = { ...idsAllDiffer(['repository']), read: new Map([['rulesets:security', 'differs']]) };
  assert.equal(writeAllowed('PATCH', `/repos/${ORG}/rulesets`, clone(SECURITY_BODY), ids, cfg), null);
  assert.match(String(writeAllowed('PATCH', `/repos/${ORG}/rulesets`, clone(SECURITY_BODY), { ...ids, stages: new Set(['rulesets']) }, cfg)), /stage repository is not named/);
});

test('--check-workflows reads flow mappings and local actions, and fails closed on a uses it cannot read', () => {
  const root = join(dir, 'repo-flow');
  rmSync(root, { recursive: true, force: true });
  const wf = join(root, '.github', 'workflows');
  mkdirSync(wf, { recursive: true });
  mkdirSync(join(root, '.github', 'actions', 'outer'), { recursive: true });
  mkdirSync(join(root, '.github', 'actions', 'inner'), { recursive: true });
  const sha = 'c'.repeat(40);
  writeFileSync(join(wf, 'flow.yml'), [
    'jobs:',
    '  a:',
    '    steps:',
    '      - {uses: evil/thing@v1}',
    `      - { name: ok, "uses": "actions/checkout@${sha}" }`,
    '      - uses: ./.github/actions/outer',
    '      - uses: ./.github/actions/missing',
    '      - uses: ./.github/workflows/flow.yml',
    '      - uses: ../outside',
    '      - {name: "step #1", uses: evil/hash@v1}',
    '      - {name: "a \\" #", uses: evil/escaped@v1}',
    '    steps2: [uses: evil/sequence@v1]',
    '      - uses: evil/two words',
    '      - uses:',
    '        # uses: commented/out@v1',
  ].join('\n'));
  writeFileSync(join(root, '.github', 'actions', 'outer', 'action.yml'), ['runs:', '  using: composite', '  steps:', '    - uses: ./.github/actions/inner', `    - uses: step-security/harden-runner@${sha}`].join('\n'));
  writeFileSync(join(root, '.github', 'actions', 'inner', 'action.yaml'), ['runs:', '  using: composite', '  steps:', '    - uses: evil/inner@v2', '    - uses: ./.github/actions/outer'].join('\n'));
  const found = workflowFindings(wf, CFG).map((f) => `${f.file} | ${f.ref} | ${f.problems.join('; ') || 'ok'}`);
  assert.deepEqual(found, [
    'flow.yml | evil/thing@v1 | not in allowedActionPatterns; not pinned to a full commit SHA',
    `flow.yml | actions/checkout@${sha} | ok`,
    '.github/actions/inner/action.yaml | evil/inner@v2 | not in allowedActionPatterns; not pinned to a full commit SHA',
    '.github/actions/inner/action.yaml | ./.github/actions/outer | ok',
    '.github/actions/outer/action.yml | ./.github/actions/inner | ok',
    `.github/actions/outer/action.yml | step-security/harden-runner@${sha} | ok`,
    'flow.yml | ./.github/actions/outer | ok',
    'flow.yml | ./.github/actions/missing | local action without action.yml',
    'flow.yml | ../outside | not in allowedActionPatterns; not pinned to a full commit SHA',
    'flow.yml | evil/hash@v1 | not in allowedActionPatterns; not pinned to a full commit SHA',
    'flow.yml | evil/escaped@v1 | not in allowedActionPatterns; not pinned to a full commit SHA',
    'flow.yml | (unreadable) | a uses that this check cannot read',
    'flow.yml | (unreadable) | a uses that this check cannot read',
    'flow.yml | (unreadable) | a uses that this check cannot read',
  ]);
});

// --- the organization overview (read only) -------------------------------------------------------------------------
//
// A second fake GitHub on 127.0.0.1 with six repositories of the organization, listed two per page: one with the
// whole target (a ruleset), one with classic branch protection and an unpinned action, one with nothing, one that
// answers 403 to everything, one with Actions off, one archived. It answers every non-GET with 200, so that only the
// recorded methods show a write; the overview must send none.

const OV_SHA = 'd'.repeat(40);
const OV_BASELINE = 'expertni-sluzby/security-baseline/.github/workflows/baseline.yml@v1';
const OV = { full: 'alpha-full', classic: 'bravo-classic', bare: 'charlie-bare', locked: 'delta-locked', off: 'echo-off', old: 'foxtrot-old' };

function overviewRepo(name, id, values = {}) {
  return {
    id,
    name,
    private: false,
    visibility: 'public',
    archived: false,
    default_branch: 'main',
    size: 100,
    security_and_analysis: { secret_scanning: { status: 'disabled' }, secret_scanning_push_protection: { status: 'disabled' } },
    rules: [],
    classic: null,
    rulesets: [],
    workflow: { default_workflow_permissions: 'write', can_approve_pull_request_reviews: true },
    permissions: { enabled: true, allowed_actions: 'all', sha_pinning_required: false },
    selected: null,
    forkPublic: { approval_policy: 'first_time_contributors' },
    forkPrivate: { run_workflows_from_fork_pull_requests: true, send_write_tokens_to_workflows: false, send_secrets_and_variables: false, require_approval_for_fork_pr_workflows: true },
    workflows: null,
    ...values,
  };
}

function overviewWorld() {
  const enabled = { secret_scanning: { status: 'enabled' }, secret_scanning_push_protection: { status: 'enabled' } };
  const repos = [
    overviewRepo(OV.off, 3005, { private: true, visibility: 'internal', permissions: { enabled: false }, workflow: { ...WORKFLOW_BODY }, security_and_analysis: enabled, workflows: new Map() }),
    overviewRepo(OV.full, 3001, {
      security_and_analysis: enabled,
      rules: [
        { type: 'pull_request', parameters: { required_approving_review_count: 1 }, ruleset_source_type: 'Repository', ruleset_id: 10 },
        { type: 'non_fast_forward' }, { type: 'deletion' },
        { type: 'required_status_checks', parameters: { required_status_checks: [{ context: 'baseline / gate', integration_id: ACTIONS_APP_ID }] } },
      ],
      rulesets: [
        { id: 10, name: 'protection', target: 'branch', enforcement: 'active', rules: [] },
        { id: 11, name: 'release-tags', target: 'tag', enforcement: 'active', bypass_actors: [], conditions: { ref_name: { include: ['refs/tags/v*'], exclude: [] } }, rules: [{ type: 'deletion' }, { type: 'non_fast_forward' }, { type: 'update' }] },
        { id: 12, name: 'old-tags', target: 'tag', enforcement: 'evaluate', rules: [] },
      ],
      workflow: { ...WORKFLOW_BODY },
      permissions: { ...ACTIONS_BODY },
      selected: { github_owned_allowed: true, verified_allowed: false, patterns_allowed: [OV_BASELINE] },
      forkPublic: { ...FORK_PUBLIC_BODY },
      workflows: new Map([['security.yml', `jobs:\n  baseline:\n    uses: ${OV_BASELINE}\n  build:\n    steps:\n      - uses: step-security/harden-runner@${OV_SHA}\n      - uses: actions/checkout@${OV_SHA}\n`]]),
    }),
    overviewRepo(OV.classic, 3002, {
      private: true,
      visibility: 'private',
      classic: { required_status_checks: { strict: false, contexts: ['baseline / gate'], checks: [{ context: 'baseline / gate', app_id: ACTIONS_APP_ID }] }, required_pull_request_reviews: { required_approving_review_count: 2 }, enforce_admins: { enabled: false }, allow_force_pushes: { enabled: false }, allow_deletions: { enabled: false } },
      workflows: new Map([
        ['security.yml', `jobs:\n  baseline:\n    uses: ${OV_BASELINE}\n  x:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: ./.github/actions/local\n`],
        ['build.yaml', 'jobs:\n  y:\n    steps:\n      - uses: docker://alpine:3\n'],
        ['README.md', 'not a workflow'],
      ]),
    }),
    overviewRepo(OV.bare, 3003),
    overviewRepo(OV.locked, 3004, { private: true, visibility: 'private', security_and_analysis: null }),
    overviewRepo(OV.old, 3006, { archived: true }),
  ];
  return {
    scopes: 'admin:org, repo',
    org: { login: ORG, id: CFG.organization.id, plan: { name: 'team' }, two_factor_requirement_enabled: false },
    membership: { state: 'active', role: 'admin', organization: { login: ORG, id: CFG.organization.id } },
    orgWorkflow: { default_workflow_permissions: 'write', can_approve_pull_request_reviews: true },
    orgPermissions: { enabled_repositories: 'all', allowed_actions: 'all', sha_pinning_required: false },
    orgForkPublic: { approval_policy: 'first_time_contributors' },
    orgForkPrivate: { run_workflows_from_fork_pull_requests: false, send_write_tokens_to_workflows: false, send_secrets_and_variables: false, require_approval_for_fork_pr_workflows: false },
    orgRulesets: [],
    repos,
  };
}

function overviewGitHub() {
  const state = { requests: [], w: null, failPrefix: [], remaining: null, limitAt: null, pageSize: 2, endless: new Set(), failPage: null };
  const server = createServer((req, res) => {
    req.on('data', () => {});
    req.on('end', () => {
      const url = new URL(req.url, 'http://127.0.0.1');
      const path = url.pathname;
      state.requests.push({ method: req.method, path, query: Object.fromEntries(url.searchParams) });
      const headers = { 'Content-Type': 'application/json' };
      if (state.remaining !== null) {
        state.remaining = Math.max(0, state.remaining - 1);
        Object.assign(headers, { 'X-RateLimit-Remaining': String(state.remaining), 'X-RateLimit-Reset': '1798200000' });
      }
      const send = (status, body, extra = {}) => {
        res.writeHead(status, { ...headers, ...extra });
        res.end(body === undefined ? '' : JSON.stringify(body));
      };
      const error = (status, message, extra) => send(status, { message, documentation_url: 'https://docs.github.com/rest' }, extra);
      if (state.limitAt === `${req.method} ${path}`) return error(403, `API rate limit exceeded (${req.headers.authorization})`, { 'X-RateLimit-Remaining': '0' });
      if (req.headers.authorization !== `Bearer ${personToken}`) return error(401, `Bad credentials (${req.headers.authorization})`);
      if (req.method !== 'GET') return send(200, {});
      if (state.failPrefix.some((p) => path.startsWith(p))) return error(403, `Resource not accessible (${req.headers.authorization})`);
      const w = state.w;
      const o = `/orgs/${ORG}`;
      if (path === '/user') return send(200, { login: LOGIN, id: 4242 }, { 'X-OAuth-Scopes': w.scopes });
      if (path === `/user/memberships/orgs/${ORG}`) return send(200, w.membership);
      if (path === o) return send(200, w.org);
      if (path === `${o}/actions/permissions/workflow`) return send(200, w.orgWorkflow);
      if (path === `${o}/actions/permissions`) return send(200, w.orgPermissions);
      if (path === `${o}/actions/permissions/fork-pr-contributor-approval`) return send(200, w.orgForkPublic);
      if (path === `${o}/actions/permissions/fork-pr-workflows-private-repos`) return send(200, w.orgForkPrivate);
      if (path === `${o}/rulesets`) return send(200, w.orgRulesets);
      if (path === '/apps/github-actions') return send(200, { id: ACTIONS_APP_ID, slug: 'github-actions', name: 'GitHub Actions' });
      if (path === `${o}/repos`) {
        if (state.failPage && url.searchParams.get('page') === state.failPage) return error(502, 'Server Error');
        // Pages of pageSize, with a Link header as GitHub sends it; per_page is not honoured, so the script must follow the header.
        const page = Number(url.searchParams.get('page') ?? '1');
        // An endless list (state.endless) answers the first page again and again, always with a next page.
        const endless = state.endless.has(path);
        const items = endless ? w.repos.slice(0, state.pageSize) : w.repos.slice((page - 1) * state.pageSize, page * state.pageSize);
        const more = endless || page * state.pageSize < w.repos.length;
        const listed = items.map((r) => ({ id: r.id, name: r.name, full_name: `${ORG}/${r.name}`, private: r.private, visibility: r.visibility, archived: r.archived, default_branch: r.default_branch, size: r.size, security_and_analysis: r.security_and_analysis }));
        return send(200, listed, more ? { Link: `<https://api.github.com/organizations/1/repos?page=${page + 1}>; rel="next"` } : {});
      }
      const m = /^\/repos\/([^/]+)\/([^/]+)\/(.*)$/.exec(path);
      const r = m && m[1] === ORG ? w.repos.find((x) => x.name === m[2]) : null;
      if (r) {
        const rest = m[3];
        // An empty repository, as GitHub answers it: no branch, no content.
        if (r.empty && rest === 'branches/main/protection') return error(404, 'Branch not found');
        if (r.empty && rest.startsWith('contents/')) return error(404, 'This repository is empty.');
        if (rest === 'rules/branches/main') return send(200, r.rules, state.endless.has(path) ? { Link: '<https://api.github.com/x?page=2>; rel="next"' } : {});
        if (rest === 'branches/main/protection') return r.classic ? send(200, r.classic) : error(404, 'Branch not protected');
        if (rest === 'rulesets') {
          const targets = url.searchParams.get('targets');
          return send(200, r.rulesets.filter((x) => !targets || targets.split(',').includes(x.target)).map((x) => ({ id: x.id, name: x.name, target: x.target, enforcement: x.enforcement })));
        }
        const rs = /^rulesets\/(\d+)$/.exec(rest);
        if (rs) return send(200, r.rulesets.find((x) => x.id === Number(rs[1])));
        if (rest === 'actions/permissions/workflow') return send(200, r.workflow);
        if (rest === 'actions/permissions') return send(200, r.permissions);
        if (rest === 'actions/permissions/selected-actions') return r.selected ? send(200, r.selected) : error(409, 'allowed_actions is not selected');
        if (rest === 'actions/permissions/fork-pr-contributor-approval') return send(200, r.forkPublic);
        if (rest === 'actions/permissions/fork-pr-workflows-private-repos') return send(200, r.forkPrivate);
        if (rest === 'contents/.github/workflows') {
          if (!r.workflows) return error(404, 'Not Found');
          return send(200, [...r.workflows.keys()].map((name) => ({ type: 'file', name, path: `.github/workflows/${name}` })));
        }
        const file = /^contents\/\.github\/workflows\/([^/]+)$/.exec(rest);
        if (file && r.workflows?.has(decodeURIComponent(file[1]))) {
          return send(200, { type: 'file', encoding: 'base64', content: Buffer.from(r.workflows.get(decodeURIComponent(file[1]))).toString('base64') });
        }
      }
      return error(404, `no route ${req.method} ${path} (${req.headers.authorization})`);
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, state, port: server.address().port })));
}

let ov;
before(async () => { ov = await overviewGitHub(); });
after(() => ov.server.close());
beforeEach(() => {
  Object.assign(ov.state, { requests: [], w: overviewWorld(), failPrefix: [`/repos/${ORG}/${OV.locked}/`], remaining: null, limitAt: null, endless: new Set(), failPage: null });
});

/** Runs --overview against the overview's fake GitHub. */
function overviewRun(args = [], { config = null } = {}) {
  return script(['--overview', ORG, ...args], { config, env: { GITHUB_HARDENING_TEST_BASE_URL: `http://127.0.0.1:${ov.port}` } });
}
const statusesOf = (stdout, name) => {
  const line = stdout.split('\n').find((l) => l.startsWith(`${name} | `) && l.split(' | ').length === 12);
  return line?.split(' | ').slice(3);
};
const detail = (stdout, name, column) => stdout.split('\n').find((l) => l.startsWith(`${name} | ${column} | `));

test('--overview: every page of repositories, archived ones listed and not read, the table, the details, the summary; exit 0 with differences', async () => {
  const run = await overviewRun();
  assert.equal(run.code, 0, run.stderr + run.stdout);
  assertClean(run);
  assert.deepEqual(ghCalls(), [GH_ARGS]);
  // Pagination: three pages of two, the next one asked for while the Link header names rel="next".
  assert.deepEqual(ov.state.requests.filter((r) => r.path === `/orgs/${ORG}/repos`).map((r) => r.query.page), ['1', '2', '3']);
  assert.ok(ov.state.requests.filter((r) => r.path === `/orgs/${ORG}/repos`).every((r) => r.query.type === 'all' && r.query.per_page === '100'));
  // The archived repository is a row of n/a and gets no request.
  assert.ok(!ov.state.requests.some((r) => r.path.includes(OV.old)));
  assert.deepEqual(statusesOf(run.stdout, OV.old), Array(9).fill('n/a'));
  assert.match(run.stdout, new RegExp(`^${OV.old} \\| public, archived \\| - \\|`, 'm'));
  // Columns: default branch, required check, release tags, workflow token, Actions policy, fork PRs, secret scanning, baseline caller, pinned actions.
  assert.deepEqual(statusesOf(run.stdout, OV.full), Array(9).fill('ok'));
  assert.deepEqual(statusesOf(run.stdout, OV.classic), ['ok', 'ok', 'differs', 'differs', 'differs', 'differs', 'differs', 'ok', 'differs']);
  assert.deepEqual(statusesOf(run.stdout, OV.bare), ['differs', 'differs', 'differs', 'differs', 'differs', 'differs', 'differs', 'differs', 'n/a']);
  assert.deepEqual(statusesOf(run.stdout, OV.locked), Array(9).fill('unreadable'));
  assert.deepEqual(statusesOf(run.stdout, OV.off), ['differs', 'differs', 'differs', 'ok', 'n/a', 'n/a', 'ok', 'differs', 'n/a']);
  assert.match(run.stdout, new RegExp(`^${OV.off} \\| internal \\| - \\|`, 'm'));
  // The rows are sorted by name, whatever the order of the list.
  const names = run.stdout.split('\n').filter((l) => l.split(' | ').length === 12 && !l.startsWith('repository |')).map((l) => l.split(' | ')[0]);
  assert.deepEqual(names, Object.values(OV));
  // Details: the classic protection, the unpinned action and docker image of a baseline caller, the 403 of one repository.
  assert.equal(detail(run.stdout, OV.full, 'default branch'), undefined, 'an ok cell has no detail line');
  // An ok cell with a note (a reusable workflow not judged for pinning) has one.
  assert.match(detail(run.stdout, OV.full, 'pinned actions'), /\| ok \| 3 uses, every action pinned; 1 reusable workflow\(s\) not judged for pinning: expertni-sluzby\/security-baseline\/\.github\/workflows\/baseline\.yml@v1$/);
  assert.match(detail(run.stdout, OV.classic, 'pinned actions'), /\| differs \| 2 not pinned: build\.yaml: docker:\/\/alpine:3, security\.yml: actions\/checkout@v4; 1 reusable workflow\(s\) not judged for pinning: expertni-sluzby\/security-baseline\/\.github\/workflows\/baseline\.yml@v1; 1 local action\(s\) not followed$/);
  assert.match(run.stdout, /^this report lists weaknesses of the repositories, private ones included: do not publish it$/m);
  assert.match(run.stdout, /required check "baseline \/ gate" of app github-actions \(15368\)/);
  assert.match(detail(run.stdout, OV.classic, 'release tags'), /\| differs \| no active tag ruleset$/);
  assert.match(detail(run.stdout, OV.bare, 'default branch'), /\| differs \| no protection found; missing: pull request required, at least 1 approval, force push blocked, deletion blocked$/);
  assert.match(detail(run.stdout, OV.bare, 'baseline caller'), /\| differs \| no workflow file$/);
  assert.match(detail(run.stdout, OV.locked, 'workflow token'), /\| unreadable \| HTTP 403: Resource not accessible \(\[hidden\]\)$/);
  assert.match(detail(run.stdout, OV.locked, 'secret scanning'), /\| unreadable \| not returned/);
  // The organization block: the rows of --check and the ones only the overview reads.
  assert.match(rowOf(run.stdout, `org ${ORG}: two-factor authentication required`), /\| false \|.*\| differs$/);
  assert.match(rowOf(run.stdout, `org ${ORG}: workflow token permissions`), /\| differs$/);
  assert.match(rowOf(run.stdout, `org ${ORG}: Actions policy`), /"allowed_actions":"all".*\| differs$/);
  assert.match(rowOf(run.stdout, `org ${ORG}: workflows of fork pull requests (public repositories)`), /\| differs$/);
  assert.match(rowOf(run.stdout, `org ${ORG}: workflows of fork pull requests (private repositories)`), /\| ok$/);
  assert.match(rowOf(run.stdout, `org ${ORG}: classic tokens`), /no REST API .*\| manual$/);
  assert.match(rowOf(run.stdout, `org ${ORG}: rulesets of the organization`), /\| none \|.*\| info$/);
  // The closing summary per column, over the five repositories read.
  assert.match(run.stdout, /^summary \(5 repositories read\):$/m);
  assert.match(run.stdout, /^default branch: 2 of 5 ok; differs 2, manual 0, unreadable 1, n\/a 0$/m);
  assert.match(run.stdout, /^baseline caller: 2 of 5 ok; differs 2, manual 0, unreadable 1, n\/a 0$/m);
  assert.match(run.stdout, /^pinned actions: 1 of 5 ok; differs 1, manual 0, unreadable 1, n\/a 2$/m);
  assert.match(run.stdout, /^OVERVIEW COMPLETE: 5 repositories read, nothing changed; it shows the state and enforces nothing \(exit 0\)$/m);
});

test('--overview sends only GET: no write of any kind, also with a configuration', async () => {
  for (const config of [null, configFile('ov-managed.json', (c) => { c.repositories[0].name = OV.full; c.repositories[0].id = 3001; }).file]) {
    ov.state.requests = [];
    const run = await overviewRun([], { config });
    assert.equal(run.code, 0, run.stderr);
    assert.ok(ov.state.requests.length > 30);
    assert.deepEqual(ov.state.requests.filter((r) => r.method !== 'GET'), [], 'the overview sent a request that is not a GET');
  }
  // Nothing of the write path is reachable: the main fake got no request either.
  assert.deepEqual(api.state.requests, []);
});

test('--overview --json writes the same data as JSON, without the token', async () => {
  const file = join(dir, 'overview.json');
  rmSync(file, { force: true });
  const run = await overviewRun(['--json', file]);
  assert.equal(run.code, 0, run.stderr);
  const text = readFileSync(file, 'utf8');
  // Owner-only: the report lists weaknesses of private repositories.
  assert.equal(statSync(file).mode & 0o777, 0o600);
  assert.ok(!text.includes(personToken));
  assert.doesNotMatch(text, /Bearer /);
  const json = JSON.parse(text);
  assert.equal(json.complete, true);
  assert.equal(json.stopped, null);
  assert.deepEqual(json.organization, { login: ORG, id: CFG.organization.id });
  assert.equal(json.requiredCheck, 'baseline / gate');
  assert.deepEqual(json.columns.map((c) => c.key), ['defaultBranch', 'requiredCheck', 'releaseTags', 'workflowToken', 'actionsPolicy', 'forkPullRequests', 'secretScanning', 'baselineCaller', 'pinnedActions']);
  assert.deepEqual(json.repositories.map((r) => r.name), Object.values(OV));
  const full = json.repositories.find((r) => r.name === OV.full);
  assert.equal(full.managed, null);
  assert.ok(Object.values(full.cells).every((c) => c.status === 'ok'));
  assert.match(full.cells.defaultBranch.current, /pull request required, 1 approval\(s\), force push blocked, deletion blocked \(ruleset\)/);
  assert.match(full.cells.releaseTags.current, /^release-tags on refs\/tags\/v\*$/);
  assert.match(full.cells.baselineCaller.current, /security\.yml: expertni-sluzby\/security-baseline\/\.github\/workflows\/baseline\.yml@v1/);
  assert.match(json.repositories.find((r) => r.name === OV.classic).cells.defaultBranch.current, /2 approval\(s\).*\(classic protection\)/);
  const old = json.repositories.find((r) => r.name === OV.old);
  assert.equal(old.archived, true);
  assert.equal(old.cells, null);
  assert.deepEqual(json.summary.defaultBranch, { ok: 2, differs: 2, manual: 0, unreadable: 1, 'n/a': 0 });
  assert.equal(json.organizationSettings.find((r) => r.setting.endsWith('two-factor authentication required')).status, 'differs');
  // The text table says the same as the JSON.
  for (const r of json.repositories.filter((x) => x.cells)) assert.deepEqual(statusesOf(run.stdout, r.name), Object.values(r.cells).map((c) => c.status), r.name);
});

test('--overview with --config marks the managed repositories; another organization or id is refused; --required-check names the check', async () => {
  const { file } = configFile('ov-config.json', (c) => {
    c.repositories[0].name = OV.full;
    c.repositories[0].id = 3001;
    c.repositories[1].name = OV.classic;
    c.repositories[1].id = 9999;
  });
  const run = await overviewRun([], { config: file });
  assert.equal(run.code, 0, run.stderr);
  assert.match(run.stdout, new RegExp(`^${OV.full} \\| public \\| yes \\|`, 'm'));
  assert.match(run.stdout, new RegExp(`^${OV.classic} \\| private \\| id differs \\|`, 'm'));
  assert.match(run.stdout, new RegExp(`^${OV.bare} \\| public \\| no \\|`, 'm'));
  assert.match(run.stdout, /managed: the repositories of /);

  const other = configFile('ov-other.json', (c) => { c.organization.login = 'another-org'; }).file;
  const refused = await overviewRun([], { config: other });
  assert.equal(refused.code, 1);
  assert.match(refused.stderr, /configuration of another-org, not of /);
  const wrongId = configFile('ov-id.json', (c) => { c.organization.id = 7; }).file;
  const refusedId = await overviewRun([], { config: wrongId });
  assert.equal(refusedId.code, 1);
  assert.match(refusedId.stderr, /answers id 1001, not 7/);

  const check = await overviewRun(['--required-check', 'ci / test']);
  assert.equal(check.code, 0, check.stderr);
  assert.equal(statusesOf(check.stdout, OV.full)[1], 'differs');
  assert.match(detail(check.stdout, OV.full, 'required check'), /\| differs \| required: baseline \/ gate \(app 15368\)$/);
  assert.match(check.stdout, /required check "ci \/ test"/);
});

test('--overview stops politely at the rate limit: partial output, no retry, exit 1', async () => {
  // 9 requests before the list (the App included), 3 pages, 10 for the first repository: then fewer than 50 are left.
  ov.state.remaining = 71;
  const file = join(dir, 'overview-partial.json');
  const run = await overviewRun(['--json', file]);
  assert.equal(run.code, 1, run.stdout);
  assertClean(run);
  assert.deepEqual(statusesOf(run.stdout, OV.full), Array(9).fill('ok'));
  assert.deepEqual(statusesOf(run.stdout, OV.classic), Array(9).fill('not read'));
  assert.match(run.stdout, /^OVERVIEW INCOMPLETE: only 49 requests are left of the token's rate limit \(the overview keeps 50\); stopped without retrying; run it again after 2026-.*; 1 of 5 listed repositories read, nothing changed$/m);
  assert.match(run.stdout, new RegExp(`^${OV.classic} \\| all \\| not read \\| not read: the overview stopped \\(rate limit\\)$`, 'm'));
  assert.equal(ov.state.requests.length, 22);
  const json = JSON.parse(readFileSync(file, 'utf8'));
  assert.equal(json.complete, false);
  assert.match(json.stopped, /rate limit/);

  // A 403 with x-ratelimit-remaining 0 (the primary limit) stops at once; the request is not repeated.
  ov.state.requests = [];
  ov.state.remaining = null;
  ov.state.limitAt = `GET /repos/${ORG}/${OV.classic}/rules/branches/main`;
  const limited = await overviewRun();
  assert.equal(limited.code, 1);
  assertClean(limited);
  assert.match(limited.stderr, /stopped: GET \/repos\/.*\/rules\/branches\/main: HTTP 403: API rate limit exceeded \(\[hidden\]\): GitHub's rate limit; stopped without retrying/);
  assert.equal(ov.state.requests.filter((r) => r.path === `/repos/${ORG}/${OV.classic}/rules/branches/main`).length, 1);
  assert.equal(ov.state.requests.at(-1).path, `/repos/${ORG}/${OV.classic}/rules/branches/main`);
  assert.deepEqual(statusesOf(limited.stdout, OV.full), Array(9).fill('ok'));
});

test('parseArgs: --overview takes an organization, optional --config, --json and --required-check, nothing else', () => {
  assert.deepEqual(parseArgs(['--overview', 'acme']), { mode: 'overview', organization: 'acme', config: null, json: null, requiredCheck: null });
  assert.deepEqual(parseArgs(['--config', 'c.json', '--overview', 'acme', '--json', 'o.json', '--required-check', 'baseline / gate']), { mode: 'overview', organization: 'acme', config: 'c.json', json: 'o.json', requiredCheck: 'baseline / gate' });
  for (const bad of [['--overview'], ['--overview', 'acme', '--yes'], ['--overview', '-acme'], ['--overview', 'acme', '--overview', 'b'], ['--overview', 'acme', '--check'], ['--overview', 'acme', '--json'], ['--overview', 'acme', '--only', 'org'], ['--overview', 'acme', '--required-check', 'a|b'], ['--overview', 'acme/repo']]) {
    assert.ok(parseArgs(bad).error, JSON.stringify(bad));
  }
});

test('the overview cells: branch facts by target, the required check from its App, tag rulesets, workflow pinning', () => {
  const { branchFacts, defaultBranchCell, requiredCheckCell, requiredCheckTarget, releaseTagsCell, workflowCells } = mod;
  const none = branchFacts([], null);
  assert.equal(defaultBranchCell(none).status, 'differs');
  assert.equal(defaultBranchCell(none, null, 'classic protection: HTTP 403').status, 'unreadable');
  // A ruleset that is already enough makes the cell ok even when the classic protection could not be read.
  const history = [{ type: 'non_fast_forward' }, { type: 'deletion' }];
  const enough = branchFacts([{ type: 'pull_request', parameters: { required_approving_review_count: 1 } }, ...history], null);
  assert.equal(defaultBranchCell(enough, null, 'classic protection: HTTP 403').status, 'ok');
  // No approval is not enough for the default target; force push allowed by classic protection is not either.
  assert.equal(defaultBranchCell(branchFacts([{ type: 'pull_request', parameters: { required_approving_review_count: 0 } }, ...history], null)).status, 'differs');
  assert.equal(defaultBranchCell(branchFacts([], { required_pull_request_reviews: { required_approving_review_count: 1 }, allow_force_pushes: { enabled: true }, allow_deletions: { enabled: false } })).status, 'differs');
  // Judged by the configured kinds: minimal needs only the history rules, protection a pull request without
  // approval, review also the review settings of --check.
  assert.equal(defaultBranchCell(branchFacts(history, null), ['minimal']).status, 'ok');
  assert.equal(defaultBranchCell(branchFacts([{ type: 'pull_request', parameters: { required_approving_review_count: 0 } }, ...history], null), ['protection']).status, 'ok');
  assert.match(defaultBranchCell(enough, ['protection', 'review']).current, /missing: last push approved by another, stale approvals dismissed, code owner review$/);
  const full = branchFacts([{ type: 'pull_request', parameters: { required_approving_review_count: 1, require_last_push_approval: true, dismiss_stale_reviews_on_push: true, require_code_owner_review: true } }, ...history], null);
  assert.equal(defaultBranchCell(full, ['protection', 'review']).status, 'ok');
  assert.equal(defaultBranchCell(none, ['tags']).status, 'n/a');
  // The required check: the entry --check puts into the protection ruleset; a context any source may satisfy differs.
  const target = requiredCheckTarget('baseline / gate', ACTIONS_APP_ID);
  assert.deepEqual(target, rulesetBody(CFG, REPO, 'protection', null, ACTIONS_APP_ID).rules.find((r) => r.type === 'required_status_checks').parameters.required_status_checks.at(-1));
  assert.equal(requiredCheckCell(branchFacts([], { required_status_checks: { contexts: ['baseline / gate'], checks: [{ context: 'baseline / gate', app_id: ACTIONS_APP_ID }] } }), target).status, 'ok');
  assert.equal(requiredCheckCell(branchFacts([], { required_status_checks: { contexts: ['baseline / gate'], checks: [{ context: 'baseline / gate', app_id: null }] } }), target).status, 'differs');
  assert.equal(requiredCheckCell(branchFacts([], { required_status_checks: { contexts: ['baseline / gate'] } }), target).status, 'differs');
  assert.equal(requiredCheckCell(branchFacts([{ type: 'required_status_checks', parameters: { required_status_checks: [{ context: 'baseline / gate', integration_id: 1 }] } }], null), target).status, 'differs');
  assert.match(requiredCheckCell(branchFacts([{ type: 'required_status_checks', parameters: { required_status_checks: [{ context: 'baseline / gate' }] } }], null), target).current, /baseline \/ gate \(any source\); "baseline \/ gate" is not required from app 15368$/);
  assert.equal(requiredCheckCell(none, null, { appProblem: 'github-actions: HTTP 404', context: 'baseline / gate' }).status, 'unreadable');
  assert.equal(requiredCheckCell(none, target, { kinds: ['minimal'] }).status, 'n/a');
  // Release tags: rules, ref patterns, exclusions and bypass, as --check sets the ruleset tags.
  const tagRules = [{ type: 'deletion' }, { type: 'non_fast_forward' }, { type: 'update' }];
  const good = { name: 't', bypass_actors: [], conditions: { ref_name: { include: ['refs/tags/v*'], exclude: [] } }, rules: tagRules };
  assert.equal(releaseTagsCell([good]).status, 'ok');
  assert.equal(releaseTagsCell([{ ...good, rules: [...tagRules.slice(0, 2), { type: 'update', parameters: { update_allows_fetch_and_merge: true } }] }]).status, 'differs');
  // The reviewer's probe: a ruleset that protects no tag and that anyone with the bypass may skip.
  const probe = releaseTagsCell([{ name: 'probe', bypass_actors: [{ actor_id: 5, actor_type: 'Integration', bypass_mode: 'always' }], conditions: { ref_name: { include: [], exclude: ['~ALL'] } }, rules: tagRules }]);
  assert.equal(probe.status, 'differs');
  assert.match(probe.current, /includes no tag, excludes ~ALL, bypass Integration \(always\)$/);
  assert.equal(releaseTagsCell([{ ...good, conditions: { ref_name: { include: ['refs/tags/v*'], exclude: ['refs/tags/v0*'] } } }]).status, 'differs');
  assert.equal(releaseTagsCell([{ ...good, bypass_actors: undefined }]).status, 'unreadable');
  // With the configuration's patterns the ruleset must include them.
  assert.equal(releaseTagsCell([good], ['refs/tags/v*']).status, 'ok');
  assert.match(releaseTagsCell([good], ['refs/tags/release-*']).current, /does not include refs\/tags\/release-\*/);
  assert.equal(releaseTagsCell([], false).status, 'n/a');
  // Without the configuration the include must cover release tags (refs/tags/v1.2.3).
  const covers = (include) => releaseTagsCell([{ ...good, conditions: { ref_name: { include, exclude: [] } } }]);
  for (const include of [['~ALL'], ['v*'], ['refs/tags/*'], ['refs/tags/release-*', 'refs/tags/v*']]) assert.equal(covers(include).status, 'ok', JSON.stringify(include));
  assert.match(covers(['refs/tags/release-*']).current, /does not cover release tags \(refs\/tags\/v1\.2\.3\)$/);
  // Workflows: a uses that cannot be read is a finding (fail closed); a caller that is unreadable stays unreadable.
  const cells = workflowCells([{ path: 'a.yml', text: 'jobs:\n  a:\n    steps: [uses: x/y@v1]\n' }], ['b.yml (HTTP 403)']);
  assert.equal(cells.pinnedActions.status, 'differs');
  assert.equal(cells.baselineCaller.status, 'unreadable');
  assert.deepEqual(workflowCells([], []), { baselineCaller: { status: 'differs', current: 'no workflow file' }, pinnedActions: { status: 'n/a', current: 'no workflow file' } });
  // A third-party reusable workflow at a branch is not judged for pinning, as in --check-workflows, and is named.
  const reusable = workflowCells([{ path: 'c.yml', text: `jobs:\n  a:\n    uses: someone/else/.github/workflows/w.yml@main\n  b:\n    steps:\n      - uses: actions/checkout@${OV_SHA}\n` }]);
  assert.deepEqual(reusable.pinnedActions, { status: 'ok', current: '2 uses, every action pinned; 1 reusable workflow(s) not judged for pinning: someone/else/.github/workflows/w.yml@main', note: '1 reusable workflow(s) not judged for pinning' });
});

test('--overview: the required check from its App, tag rulesets judged by patterns and bypass, kinds from --config, an empty repository', async () => {
  const w = ov.state.w;
  const repoOf = (name) => w.repos.find((r) => r.name === name);
  // The classic check of bravo may be satisfied by any source; alpha's tag ruleset is the reviewer's probe.
  repoOf(OV.classic).classic.required_status_checks = { strict: false, contexts: ['baseline / gate'], checks: [{ context: 'baseline / gate', app_id: null }] };
  Object.assign(repoOf(OV.full).rulesets[1], { bypass_actors: [{ actor_id: 5, actor_type: 'Integration', bypass_mode: 'always' }], conditions: { ref_name: { include: [], exclude: ['~ALL'] } } });
  // charlie is empty, as GitHub says it (Branch not found, This repository is empty); bravo reads size 0 but has
  // content (GitHub computes the size later): it is judged as any other repository.
  repoOf(OV.bare).empty = true;
  repoOf(OV.bare).size = 0;
  repoOf(OV.classic).size = 0;
  const run = await overviewRun();
  assert.equal(run.code, 0, run.stderr);
  assert.match(detail(run.stdout, OV.classic, 'required check'), /\| differs \| required: baseline \/ gate \(any source\); "baseline \/ gate" is not required from app 15368$/);
  assert.match(detail(run.stdout, OV.full, 'release tags'), /\| differs \| release-tags on no tag: includes no tag, excludes ~ALL, bypass Integration \(always\)$/);
  assert.deepEqual(statusesOf(run.stdout, OV.bare), ['n/a', 'n/a', 'differs', 'differs', 'differs', 'differs', 'differs', 'n/a', 'n/a']);
  assert.match(detail(run.stdout, OV.bare, 'default branch'), /\| n\/a \| the default branch main does not exist \(GitHub: Branch not found/);
  assert.ok(ov.state.requests.some((r) => r.path === `/repos/${ORG}/${OV.bare}/branches/main/protection`), 'the requests are sent; GitHub decides');
  assert.deepEqual(statusesOf(run.stdout, OV.classic), ['ok', 'differs', 'differs', 'differs', 'differs', 'differs', 'differs', 'ok', 'differs']);
  assert.match(detail(run.stdout, OV.classic, 'pinned actions'), /\| differs \| 2 not pinned/);
  // Without the App the required check cannot be judged.
  ov.state.failPrefix.push('/apps/');
  const noApp = await overviewRun();
  assert.equal(noApp.code, 0, noApp.stderr);
  assert.equal(statusesOf(noApp.stdout, OV.full)[1], 'unreadable');
  assert.match(noApp.stdout, /of app not resolved/);

  // With --config each managed repository is judged against its configured kinds and tag patterns.
  ov.state.w = overviewWorld();
  ov.state.failPrefix = [`/repos/${ORG}/${OV.locked}/`];
  const { file } = configFile('ov-kinds.json', (c) => {
    c.repositories[0].name = OV.full;
    c.repositories[0].id = 3001;
    c.repositories[0].rulesets.tags.patterns = ['refs/tags/release-*'];
    c.repositories[1].name = OV.classic;
    c.repositories[1].id = 3002;
  });
  const kinds = await overviewRun([], { config: file });
  assert.equal(kinds.code, 0, kinds.stderr);
  // alpha: review configured, so the review settings of --check count; its tag ruleset lacks the configured pattern.
  assert.match(detail(kinds.stdout, OV.full, 'default branch'), /\| differs \| .*missing: last push approved by another, stale approvals dismissed, code owner review$/);
  assert.match(detail(kinds.stdout, OV.full, 'release tags'), /\| differs \| .*does not include refs\/tags\/release-\*$/);
  // bravo: only minimal configured; its classic protection is enough, the required check and tags are not its target.
  assert.deepEqual(statusesOf(kinds.stdout, OV.classic).slice(0, 3), ['ok', 'n/a', 'n/a']);
  // An unmanaged repository keeps the default target.
  assert.deepEqual(statusesOf(kinds.stdout, OV.bare).slice(0, 3), ['differs', 'differs', 'differs']);
});

test('--overview: a list longer than it reads marks the overview incomplete (exit 1)', async () => {
  ov.state.endless.add(`/repos/${ORG}/${OV.full}/rules/branches/main`);
  const rules = await overviewRun();
  assert.equal(rules.code, 1, rules.stdout);
  assert.equal(ov.state.requests.filter((r) => r.path === `/repos/${ORG}/${OV.full}/rules/branches/main`).length, 100);
  assert.match(rules.stdout, new RegExp(`^OVERVIEW INCOMPLETE: lists longer than the overview reads: ${OV.full}: rules of the default branch \\(more than 100 pages of 100, not all read\\); 5 of 5 listed repositories read, nothing changed$`, 'm'));
  // The repositories are all read; only the overview as a whole is not complete.
  assert.deepEqual(statusesOf(rules.stdout, OV.classic).slice(0, 2), ['ok', 'ok']);

  ov.state.requests = [];
  ov.state.endless = new Set([`/orgs/${ORG}/repos`]);
  const file = join(dir, 'overview-truncated.json');
  const repos = await overviewRun(['--json', file]);
  assert.equal(repos.code, 1, repos.stdout);
  assert.equal(ov.state.requests.filter((r) => r.path === `/orgs/${ORG}/repos`).length, 100);
  assert.match(repos.stdout, /^organization .*: 2 \(the list is incomplete\) repositories/m);
  assert.match(repos.stdout, /^OVERVIEW INCOMPLETE: lists longer than the overview reads: the list of repositories \(more than 100 pages of 100, not all read; 200 read\); 2 of 2 listed repositories read, the list of repositories is incomplete, nothing changed$/m);
  const json = JSON.parse(readFileSync(file, 'utf8'));
  assert.equal(json.complete, false);
  assert.equal(json.listComplete, false);
});

test('--overview: a stop inside the list or the organization block keeps and prints what was read', async () => {
  ov.state.limitAt = `GET /orgs/${ORG}/repos`;
  // The limit hits the first page of the list: nothing listed, the organization rows are printed.
  let run = await overviewRun();
  assert.equal(run.code, 1);
  assert.match(rowOf(run.stdout, `org ${ORG}: two-factor authentication required`), /\| differs$/);
  assert.match(run.stdout, /^OVERVIEW INCOMPLETE: .*the list of repositories stopped after 0; 0 of 0 listed repositories read, the list of repositories is incomplete/m);

  // The reserve is reached before page 2: the two repositories of page 1 are rows "not read", the list is incomplete.
  ov.state.requests = [];
  ov.state.limitAt = null;
  ov.state.remaining = 59;
  run = await overviewRun();
  assert.equal(run.code, 1, run.stdout);
  assert.deepEqual(ov.state.requests.filter((r) => r.path === `/orgs/${ORG}/repos`).map((r) => r.query.page), ['1']);
  assert.match(run.stdout, /^OVERVIEW INCOMPLETE: only 49 requests are left .*; the list of repositories stopped after 2; 0 of 2 listed repositories read, the list of repositories is incomplete, nothing changed$/m);
  assert.deepEqual(statusesOf(run.stdout, OV.full), Array(9).fill('not read'));

  // A stop inside the organization block keeps the rows read before it.
  ov.state.requests = [];
  ov.state.remaining = null;
  ov.state.limitAt = `GET /orgs/${ORG}/actions/permissions`;
  run = await overviewRun();
  assert.equal(run.code, 1);
  assert.match(rowOf(run.stdout, `org ${ORG}: workflow token permissions`), /\| differs$/);
  assert.equal(rowOf(run.stdout, `org ${ORG}: Actions policy`), undefined);
  assert.match(run.stdout, /^OVERVIEW INCOMPLETE: GET \/orgs\/.*\/actions\/permissions: HTTP 403: API rate limit exceeded/m);
});

test('--overview: more tag rulesets or workflow files than it reads, and a failed later page of the list, make it incomplete', async () => {
  const full = ov.state.w.repos.find((r) => r.name === OV.full);
  const tagRuleset = full.rulesets[1];
  for (let i = 0; i < 21; i += 1) full.rulesets.push({ ...clone(tagRuleset), id: 100 + i, name: `tags-${i}` });
  let run = await overviewRun();
  assert.equal(run.code, 1, run.stdout);
  assert.equal(ov.state.requests.filter((r) => /\/rulesets\/1\d\d$/.test(r.path)).length, 19, 'the first 20 active tag rulesets are read');
  assert.match(run.stdout, new RegExp(`^OVERVIEW INCOMPLETE: lists longer than the overview reads: ${OV.full}: tag rulesets \\(more than 20 active tag rulesets \\(22\\), the first 20 read\\); 5 of 5 listed`, 'm'));

  ov.state.w = overviewWorld();
  ov.state.requests = [];
  const files = ov.state.w.repos.find((r) => r.name === OV.full).workflows;
  for (let i = 0; i < 101; i += 1) files.set(`w${String(i).padStart(3, '0')}.yml`, `jobs:\n  a:\n    steps:\n      - uses: actions/checkout@${OV_SHA}\n`);
  run = await overviewRun();
  assert.equal(run.code, 1, run.stdout);
  assert.equal(ov.state.requests.filter((r) => r.path.startsWith(`/repos/${ORG}/${OV.full}/contents/.github/workflows/`)).length, 100);
  assert.match(run.stdout, new RegExp(`^OVERVIEW INCOMPLETE: lists longer than the overview reads: ${OV.full}: workflow files \\(more than 100 workflow files \\(102\\), the first 100 read\\); 5 of 5 listed`, 'm'));
  assert.equal(statusesOf(run.stdout, OV.full)[8], 'unreadable');

  // A later page of the list of repositories fails: the repositories of page 1 are rows "not read".
  ov.state.w = overviewWorld();
  ov.state.requests = [];
  ov.state.failPage = '2';
  run = await overviewRun();
  assert.equal(run.code, 1, run.stdout);
  assert.deepEqual(statusesOf(run.stdout, OV.full), Array(9).fill('not read'));
  assert.deepEqual(statusesOf(run.stdout, OV.off), Array(9).fill('not read'));
  assert.match(run.stdout, /^OVERVIEW INCOMPLETE: the repositories of .*: HTTP 502: Server Error; the list of repositories stopped after 2; 0 of 2 listed repositories read, the list of repositories is incomplete, nothing changed$/m);
});
