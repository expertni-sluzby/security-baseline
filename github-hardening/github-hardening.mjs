#!/usr/bin/env node
// github-hardening: brings the GitHub settings of one organization and of the repositories its configuration names to a
// hardened target: the lesson of the Adoptium CI compromise of December 2026 (README.md next to this file). Standard
// library Node only, no dependencies.
//
//   node github-hardening.mjs --config <file> --check
//        read only: one table on standard output, setting | current | target | status (ok, info, differs, manual,
//        unreadable) and a closing line; exit 0 only when every row is ok or info, 3 when a row differs, is manual or
//        unreadable (a manual row is never verified), 1 on an error
//   node github-hardening.mjs --config <file> --only <stage> [--only <stage> ...] [--yes]
//        reads the same, prints the table and the changes of the named stages (actions, repository, rulesets, org;
//        STAGES below), and applies them only after the person types the full name of the first repository of the
//        configuration (<organization>/<repository>) on standard input, or with --yes; then reads again and prints the
//        table; a second run changes nothing. rulesets never with actions in one run; org only when named (it changes
//        the default of every repository of the organization)
//   node github-hardening.mjs --config <file> --check-workflows <directory>
//        offline, no token, no request: every action and reusable workflow outside the repository that the workflow
//        files of <directory> use is allowed by allowedActionPatterns (GitHub's own: by github_owned_allowed), and every
//        action is pinned to a full commit SHA; exit 0 when all are, 3 when one is not, 1 on an error
//   node github-hardening.mjs --overview <organization> [--config <file>] [--required-check <context>] [--json <file>]
//        read only, GET only, no configuration needed: every repository of the organization (archived ones listed, not
//        read) against the target of this script, one table repository x column with ok, differs, manual, unreadable,
//        n/a; the organization's rows; a closing summary per column; --json writes the same as JSON (mode 0600: the
//        report lists weaknesses of private repositories). --config marks the repositories it names as managed and
//        judges them against their configured rulesets (and gives the required check and its App). Exit 0 whenever
//        the overview completed, whatever it shows (visibility, not enforcement); 1 when it did not see everything (an
//        error, the rate limit, a list longer than it reads), after printing what it read
//
// Only an owner of the organization runs it, with their own `gh` login, from a pinned commit of this file that they
// have read (README). Every non-GET request goes through writeAllowed() (below), which accepts only the exact shapes
// listed there, for the ids this run resolved itself, each once. The script deletes nothing (no DELETE is ever sent; a
// ruleset that holds a rule this script does not manage keeps it), changes no membership, no team, no runner, no file
// of a repository, and touches no repository but the ones of the configuration, apart from the organization's default
// of the stage org. A setting the REST API cannot set is a row with status "manual" and the path in GitHub's web
// interface.
//
// The person's token. `gh auth token --hostname github.com` (GitHub CLI manual, https://cli.github.com/manual/gh_auth_token).
// The token stays in this process's memory: never in an argument list, an environment variable, a file, or any output.
// Its scopes are read from the X-OAuth-Scopes header
// (https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps). The repository endpoints
// below need `repo`, the organization's Actions endpoints `admin:org` (their reference pages say so).
//
// GitHub REST API (https://api.github.com), with Accept: application/vnd.github+json and X-GitHub-Api-Version: 2026-03-10
// (https://docs.github.com/en/rest/about-the-rest-api/api-versions), read 24 Dec 2026:
//   GET    /user                                    https://docs.github.com/en/rest/users/users#get-the-authenticated-user
//   GET    /orgs/{org}                              https://docs.github.com/en/rest/orgs/orgs#get-an-organization
//          (id, plan.name, two_factor_requirement_enabled: "To see the full details about an organization, the
//          authenticated user must be an organization owner"; PATCH /orgs/{org} has no field that sets the 2FA
//          requirement, https://docs.github.com/en/rest/orgs/orgs#update-an-organization)
//   GET    /orgs/{org}/repos                        https://docs.github.com/en/rest/repos/repos#list-organization-repositories
//          (type=all, per_page max 100: the repositories that the organization's workflow setting reaches; one page)
//   GET    /user/memberships/orgs/{org}             https://docs.github.com/en/rest/orgs/members#get-an-organization-membership-for-the-authenticated-user
//   GET    /repos/{owner}/{repo}                    https://docs.github.com/en/rest/repos/repos#get-a-repository
//          (id, owner.id, private, archived, default_branch, security_and_analysis: seen only by an admin of the
//          repository or an owner or security manager of the organization)
//   PATCH  /repos/{owner}/{repo}                    https://docs.github.com/en/rest/repos/repos#update-a-repository
//          (200; security_and_analysis.secret_scanning and .secret_scanning_push_protection, each {status: enabled};
//          for a private repository secret scanning is "Available with GitHub Secret Protection enabled on GitHub Team
//          or GitHub Enterprise Cloud",
//          https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning)
//   GET    /repos/{owner}/{repo}/rulesets           https://docs.github.com/en/rest/repos/rules#get-all-repository-rulesets
//          (includes_parents=false: only the repository's own rulesets; per_page max 100)
//   GET    /repos/{owner}/{repo}/rulesets/{id}      https://docs.github.com/en/rest/repos/rules#get-a-repository-ruleset
//          ("the bypass_actors property is only returned if the user making the API request has write access to the
//          ruleset")
//   POST   /repos/{owner}/{repo}/rulesets           https://docs.github.com/en/rest/repos/rules#create-a-repository-ruleset
//   PUT    /repos/{owner}/{repo}/rulesets/{id}      https://docs.github.com/en/rest/repos/rules#update-a-repository-ruleset
//          (name, target branch|tag, enforcement active, bypass_actors [{actor_id, actor_type, bypass_mode}]: actor_id
//          "Ignored for OrganizationAdmin", bypass_mode pull_request "only applies to branch rulesets";
//          conditions.ref_name.include ~DEFAULT_BRANCH or refs/tags/<pattern>, rules: deletion, non_fast_forward, update
//          {update_allows_fetch_and_merge},
//          pull_request {required_approving_review_count, dismiss_stale_reviews_on_push, require_code_owner_review,
//          require_last_push_approval, required_review_thread_resolution}, required_status_checks
//          {required_status_checks [{context, integration_id}], strict_required_status_checks_policy}. Rulesets are
//          for "customers on GitHub Team and GitHub Enterprise plans",
//          https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets)
//   GET    /apps/{app_slug}                         https://docs.github.com/en/rest/apps/apps#get-an-app
//          (the id of the App GitHub Actions, as integration_id of the required check, so that only a check run of
//          GitHub Actions satisfies it, not a commit status any token with write access can post; the slug
//          github-actions is the one of https://github.com/apps/github-actions, not named in the REST reference)
//   GET    /repos/{owner}/{repo}/contents/{path}    https://docs.github.com/en/rest/repos/contents#get-repository-content
//          (the CODEOWNERS file on the default branch; read only, the file changes through a pull request)
//   GET|PUT /repos/{owner}/{repo}/actions/permissions
//          https://docs.github.com/en/rest/actions/permissions#get-github-actions-permissions-for-a-repository and
//          #set-github-actions-permissions-for-a-repository (enabled, allowed_actions selected, sha_pinning_required:
//          "Whether actions must be pinned to a full-length commit SHA"; 204)
//   GET|PUT /repos/{owner}/{repo}/actions/permissions/selected-actions
//          #get-allowed-actions-and-reusable-workflows-for-a-repository, #set-allowed-actions-and-reusable-workflows-for-a-repository
//          (github_owned_allowed, verified_allowed, patterns_allowed; "the repository permission policy for
//          allowed_actions must be configured to selected"; the reference notes "The patterns_allowed setting only
//          applies to public repositories", README)
//   GET|PUT /repos/{owner}/{repo}/actions/permissions/workflow
//          #get-default-workflow-permissions-for-a-repository, #set-default-workflow-permissions-for-a-repository
//          (default_workflow_permissions read, can_approve_pull_request_reviews false; 409 "when changing a setting
//          is prevented by the owning organization")
//   GET|PUT /repos/{owner}/{repo}/actions/permissions/fork-pr-contributor-approval   (a public repository)
//          #get-fork-pr-contributor-approval-permissions-for-a-repository, #set-... (approval_policy
//          all_external_contributors)
//   GET|PUT /repos/{owner}/{repo}/actions/permissions/fork-pr-workflows-private-repos   (a private repository)
//          #get-private-repo-fork-pr-workflow-settings-for-a-repository, #set-... (run_workflows_from_fork_pull_requests,
//          send_write_tokens_to_workflows, send_secrets_and_variables, require_approval_for_fork_pr_workflows; only
//          run_workflows_from_fork_pull_requests is required. The reference says nothing about how the fields depend on
//          each other. An owner's run of 25 Dec 2026 sent require_approval_for_fork_pr_workflows true with
//          run_workflows_from_fork_pull_requests false: GitHub answered 204 and read the approval back as false. With
//          the runs off no fork workflow runs, so there is nothing to approve: the script neither sends nor compares
//          the approval field, FORK_PRIVATE_BODY)
//   GET|PUT /orgs/{org}/actions/permissions/workflow
//          #get-default-workflow-permissions-for-an-organization, #set-default-workflow-permissions-for-an-organization
// Read only by --overview, read 25 Dec 2026 (same API version):
//   GET    /orgs/{org}/repos?type=all           all pages (per_page 100, page; the next page while the Link header
//          names rel="next"); each item has archived, visibility, private, default_branch and security_and_analysis
//   GET    /repos/{owner}/{repo}/rules/branches/{branch}   https://docs.github.com/en/rest/repos/rules#get-rules-for-a-branch
//          (the active rules of every level, the organization's rulesets included; evaluate and disabled are not returned)
//   GET    /repos/{owner}/{repo}/branches/{branch}/protection   https://docs.github.com/en/rest/branches/branch-protection#get-branch-protection
//          (classic protection; 404 "Branch not protected" when there is none)
//   GET    /repos/{owner}/{repo}/rulesets?includes_parents=true&targets=tag and .../rulesets/{id}?includes_parents=true
//   GET    /repos/{owner}/{repo}/contents/.github/workflows and .../contents/.github/workflows/{file} (default branch)
//   GET    /orgs/{org}/actions/permissions, .../selected-actions, .../fork-pr-contributor-approval,
//          .../fork-pr-workflows-private-repos   https://docs.github.com/en/rest/actions/permissions (admin:org)
//   GET    /orgs/{org}/rulesets                 https://docs.github.com/en/rest/orgs/rules#get-all-organization-repository-rulesets
//   GET    /apps/{app_slug}                     the App of the required check, as --check resolves it
//   The rate limit: x-ratelimit-remaining and x-ratelimit-reset; 403 or 429 with remaining 0, or with retry-after, is
//   the limit (https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api). The overview stops
//   without retrying.
// No REST endpoint sets the organization's policy for personal access tokens (fine-grained: approval, maximum
// lifetime; classic: restriction): https://docs.github.com/en/rest/orgs/personal-access-tokens lists only requests,
// tokens and revocations. Those rows are "manual".
// The settings of a repository with "settings": true are the stages actions and repository; every repository gets its
// configured rulesets (stage rulesets); the stage org writes only /orgs/{org}/actions/permissions/workflow, which is the
// default of every repository of the organization.
//
// HTTPS with certificate verification, no redirect followed, a timeout on every request and a cap on the size of every
// answer. Only the tests point the script at their fake GitHub, through GITHUB_HARDENING_TEST_BASE_URL, which must be
// exactly http://127.0.0.1:<port>; the token then still comes from whatever `gh` is first on PATH (the test puts a fake
// there).
import { spawn } from 'node:child_process';
import { chmodSync, existsSync, readFileSync, readdirSync, realpathSync, writeFileSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { join, relative, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const API_ORIGIN = 'https://api.github.com';
const API_VERSION = '2026-03-10';
const MAX_BODY_BYTES = 1024 * 1024;
const TEST_BASE_URL = 'GITHUB_HARDENING_TEST_BASE_URL';
const README = 'the README of github-hardening in security-baseline';
const USAGE = 'usage: node github-hardening.mjs --config <file> --check | --config <file> --only <actions|repository|rulesets|org> [--only <stage> ...] [--yes] | --config <file> --check-workflows <directory> | --overview <organization> [--config <file>] [--required-check <context>] [--json <file>]';
/**
 * The stages of an applying run. Each run names its stages with --only; there is no run of everything. The rulesets
 * never share a run with the Actions policy: the required check must first pass under the new policy (README, order of
 * the stages), or the rulesets would block every merge. The stage org changes a setting of every repository of the
 * organization, so it runs only when named.
 */
export const STAGES = Object.freeze(['actions', 'repository', 'rulesets', 'org']);

/** The stage of a write: org for /orgs/..., rulesets, repository (the PATCH of a repository), actions. */
export function stageOf(method, path) {
  if (typeof path !== 'string') return null;
  // By the shape of the whole path, never by a part that a repository's name could also match.
  if (/^\/orgs\/[^/]+\//.test(path)) return 'org';
  if (/^\/repos\/[^/]+\/[^/]+\/rulesets(\/[0-9]+)?$/.test(path)) return 'rulesets';
  if (/^\/repos\/[^/]+\/[^/]+\/actions\/permissions(\/[a-z-]+)?$/.test(path)) return 'actions';
  if (method === 'PATCH' && /^\/repos\/[^/]+\/[^/]+$/.test(path)) return 'repository';
  return null;
}

let timeoutMs = 20_000;
let ghTimeoutMs = 60_000;

// --- output: scrubbed ----------------------------------------------------------------------------------------------

const hidden = [];
function hide(value) {
  if (typeof value !== 'string' || value.length < 3) return;
  for (const form of [value, JSON.stringify(value).slice(1, -1)]) if (!hidden.includes(form)) hidden.push(form);
}
function scrub(text) {
  let out = String(text);
  for (const value of [...hidden].sort((a, b) => b.length - a.length)) out = out.split(value).join('[hidden]');
  return out;
}
function say(message) {
  try {
    process.stderr.write(`github-hardening: ${scrub(message)}\n`);
  } catch {
    // standard error is only a report
  }
}
function fail(message, code = 1) {
  say(message);
  process.exit(code);
}
const out = (line) => process.stdout.write(`${scrub(line)}\n`);

/** An error that ends the run with its message. */
class Stop extends Error {}

// --- configuration -------------------------------------------------------------------------------------------------

const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;

/**
 * The kinds of ruleset a repository may have, each at most once:
 *   protection  the default branch: only through a pull request (no approval), the required check, no force push, no
 *               deletion; no bypass at all
 *   review      the default branch: the approvals; the only kind that may have a bypass (REVIEW_BYPASS)
 *   tags        the tags of its patterns: no update, force push or deletion; creating a tag stays possible
 *   minimal     the default branch: no force push, no deletion
 */
export const RULESET_KINDS = Object.freeze(['protection', 'review', 'tags', 'minimal']);
export const CODEOWNERS_FILES = Object.freeze(['.github/CODEOWNERS', 'CODEOWNERS', 'docs/CODEOWNERS']);

export function loadConfig(file) {
  let cfg;
  try {
    cfg = JSON.parse(readFileSync(file, 'utf8'));
  } catch (error) {
    fail(`cannot read ${file}: ${error.message}`);
  }
  const problems = configProblems(cfg);
  if (problems.length) fail(`${file} is invalid: ${problems.join('; ')}`);
  return cfg;
}

const isObject = (o) => o !== null && typeof o === 'object' && !Array.isArray(o);
function unknownKeys(o, allowed, what, problems) {
  if (!isObject(o)) return;
  const extra = Object.keys(o).filter((k) => !allowed.includes(k));
  if (extra.length) problems.push(`${what} has unknown key(s) ${extra.join(', ')}`);
}

/** Every problem of the configuration (README, Configuration); an empty list when it is valid. */
export function configProblems(cfg) {
  const problems = [];
  if (!isObject(cfg)) return ['the configuration must be a JSON object'];
  unknownKeys(cfg, ['$schema', 'description', 'organization', 'requiredCheck', 'allowedActionPatterns', 'repositories'], 'the configuration', problems);
  const named = (o, key, what) => {
    if (!NAME.test(o?.[key] ?? '')) problems.push(`${what}.${key} must be a name of letters, digits and . _ -`);
    if (!Number.isSafeInteger(o?.id) || o.id < 1) problems.push(`${what}.id must be a positive whole number`);
  };
  named(cfg.organization, 'login', 'organization');
  unknownKeys(cfg.organization, ['login', 'id'], 'organization', problems);
  if (typeof cfg.requiredCheck?.context !== 'string' || !/^[A-Za-z0-9 ._/-]{1,100}$/.test(cfg.requiredCheck.context)) problems.push('requiredCheck.context must be a check name');
  if (!/^[a-z0-9][a-z0-9-]{0,99}$/.test(cfg.requiredCheck?.appSlug ?? '')) problems.push('requiredCheck.appSlug must be an App slug');
  unknownKeys(cfg.requiredCheck, ['context', 'appSlug'], 'requiredCheck', problems);
  const repos = cfg.repositories;
  if (!Array.isArray(repos) || !repos.length) return [...problems, 'repositories must be a list of at least one repository'];
  const patterns = cfg.allowedActionPatterns;
  if (patterns !== undefined || repos.some((r) => r?.settings === true)) {
    if (!Array.isArray(patterns) || !patterns.length || patterns.some((p) => typeof p !== 'string' || !/^[A-Za-z0-9._-]+\/[A-Za-z0-9._/*-]+@[A-Za-z0-9._*-]+$/.test(p))) problems.push('allowedActionPatterns must be a list of owner/repository[/path]@ref patterns (needed when a repository has "settings": true)');
    else if (patterns.some((p) => /^(actions|github)\//.test(p))) problems.push('allowedActionPatterns must not name GitHub-owned actions (github_owned_allowed covers them)');
  }
  const names = repos.map((r) => r?.name);
  const ids = repos.map((r) => r?.id);
  if (new Set(names).size !== names.length || new Set(ids).size !== ids.length) problems.push('every repository needs its own name and id');
  repos.forEach((r, i) => {
    const what = `repositories[${i}]`;
    if (!isObject(r)) {
      problems.push(`${what} must be an object`);
      return;
    }
    named(r, 'name', what);
    unknownKeys(r, ['name', 'id', 'description', 'settings', 'rulesets', 'codeowners', 'manual'], what, problems);
    if (r.settings !== undefined && typeof r.settings !== 'boolean') problems.push(`${what}.settings must be true or false`);
    const rs = r.rulesets ?? {};
    if (!isObject(rs)) problems.push(`${what}.rulesets must be an object of ${RULESET_KINDS.join(', ')}`);
    else {
      unknownKeys(rs, RULESET_KINDS, `${what}.rulesets`, problems);
      const kinds = Object.keys(rs).filter((k) => RULESET_KINDS.includes(k));
      const rsNames = kinds.map((k) => rs[k]?.name);
      if (rsNames.some((n) => typeof n !== 'string' || !/^[A-Za-z0-9 :._-]{1,100}$/.test(n)) || new Set(rsNames).size !== rsNames.length) problems.push(`${what}: every ruleset needs its own name`);
      // The review ruleset may have a bypass; the required check and the history rules must then stay in force
      // without one, in a protection ruleset of the same repository.
      if (kinds.includes('review') && !kinds.includes('protection')) problems.push(`${what}.rulesets: review needs protection (the required check must stay without bypass)`);
      for (const k of kinds) {
        const ruleset = rs[k];
        unknownKeys(ruleset, ['name', 'bypassActors', 'patterns', 'note'], `${what}.rulesets.${k}`, problems);
        // No bypass at all, but in the review ruleset: there only organization owners, only through a pull request
        // (README: while there is one reviewer). An empty list there is the target with two reviewers.
        const actors = ruleset?.bypassActors;
        if (!Array.isArray(actors)) problems.push(`${what}.rulesets.${k}.bypassActors must be a list`);
        else if (k !== 'review' && actors.length) problems.push(`${what}.rulesets.${k}.bypassActors must be empty`);
        else if (k === 'review' && !sameJson(actors, []) && !sameJson(actors, REVIEW_BYPASS)) problems.push(`${what}.rulesets.review.bypassActors must be [] or ${JSON.stringify(REVIEW_BYPASS)}`);
        if (k === 'tags') {
          const tags = ruleset?.patterns;
          if (!Array.isArray(tags) || !tags.length || tags.some((t) => typeof t !== 'string' || !/^refs\/tags\/[A-Za-z0-9._*-]+$/.test(t))) problems.push(`${what}.rulesets.tags.patterns must be a list of refs/tags/<pattern>`);
        } else if (ruleset?.patterns !== undefined) problems.push(`${what}.rulesets.${k} takes no patterns (it is on the default branch)`);
      }
    }
    if (r.codeowners !== undefined) {
      const co = r.codeowners;
      unknownKeys(co, ['file', 'owner', 'paths'], `${what}.codeowners`, problems);
      if (!CODEOWNERS_FILES.includes(co?.file)) problems.push(`${what}.codeowners.file must be one of ${CODEOWNERS_FILES.join(', ')}`);
      if (!NAME.test(co?.owner ?? '')) problems.push(`${what}.codeowners.owner must be a GitHub login`);
      if (!Array.isArray(co?.paths) || !co.paths.length || co.paths.some((p) => typeof p !== 'string' || !/^\/[A-Za-z0-9._/-]+$/.test(p))) problems.push(`${what}.codeowners.paths must be a list of paths from the root`);
    }
    if (r.manual !== undefined) {
      if (!Array.isArray(r.manual)) problems.push(`${what}.manual must be a list`);
      else r.manual.forEach((m, j) => {
        unknownKeys(m, ['setting', 'current', 'target'], `${what}.manual[${j}]`, problems);
        for (const key of ['setting', 'current', 'target']) if (typeof m?.[key] !== 'string' || !m[key].trim() || m[key].length > 300 || /[|\n]/.test(m[key])) problems.push(`${what}.manual[${j}].${key} must be one line of text without |`);
      });
    }
  });
  return problems;
}

/** The repository of the configuration named `name`, or undefined. */
const repoConfig = (cfg, name) => cfg.repositories.find((r) => r.name === name);
const kindsOf = (repo) => RULESET_KINDS.filter((k) => repo.rulesets?.[k]);
const rulesetKey = (repoName, kind) => `${repoName}/${kind}`;

/** Where requests go: https://api.github.com, or the test's override, which must be exactly http://127.0.0.1:<port>. */
function endpoint() {
  const override = process.env[TEST_BASE_URL];
  if (override === undefined || override === '') return { origin: API_ORIGIN };
  const match = /^http:\/\/127\.0\.0\.1:([1-9][0-9]{0,4})\/?$/.exec(override);
  if (!match || Number(match[1]) > 65535) fail(`${TEST_BASE_URL}: refused: the override may only be http://127.0.0.1:<port>`);
  timeoutMs = 1_500;
  ghTimeoutMs = 5_000;
  say(`test override: requests go to http://127.0.0.1:${match[1]}, not to ${API_ORIGIN}`);
  return { origin: `http://127.0.0.1:${match[1]}` };
}

// --- the person's token from the GitHub CLI ------------------------------------------------------------------------

function personToken() {
  const login = 'sign in with `gh auth login` (GitHub CLI) as an owner of the organization first';
  return new Promise((resolve) => {
    // The environment is passed on unchanged: the GitHub CLI needs its own configuration directory.
    const child = spawn('gh', ['auth', 'token', '--hostname', 'github.com'], { stdio: ['ignore', 'pipe', 'pipe'] });
    const chunks = [];
    const err = [];
    let size = 0;
    const timer = setTimeout(() => child.kill('SIGKILL'), ghTimeoutMs);
    child.stdout.on('data', (chunk) => {
      size += chunk.length;
      if (size <= 4096) chunks.push(chunk);
    });
    child.stderr.on('data', (chunk) => {
      if (err.length < 16) err.push(chunk);
    });
    child.on('error', (error) => {
      clearTimeout(timer);
      fail(`cannot start the GitHub CLI (gh): ${error.code ?? error.message}; install it and ${login}`);
    });
    child.on('close', (code, signal) => {
      clearTimeout(timer);
      if (code !== 0) {
        const text = Buffer.concat(err).toString('utf8').replace(/\s+/g, ' ').trim().slice(0, 300);
        fail(`gh auth token ended with ${signal ?? `code ${code}`}${text ? `: ${text}` : ''}; ${login}`);
      }
      if (size > 4096) fail('gh auth token printed more than 4 KiB; refused');
      const token = Buffer.concat(chunks).toString('utf8').trim();
      hide(token);
      if (!/^[A-Za-z0-9_]{20,255}$/.test(token)) fail('gh auth token printed no token of the expected form; refused');
      hide(`Bearer ${token}`);
      resolve(token);
    });
  });
}

// --- GitHub's REST API ---------------------------------------------------------------------------------------------

const WRITE = Symbol('write guard passed');

/** One request; resolves { status, json, headers }. Every way a request can end without a complete answer rejects with a Stop. */
function apiClient(target) {
  const send = target.origin.startsWith('https:') ? httpsRequest : httpRequest;
  return (method, path, { body, token, guard } = {}) => {
    if (method !== 'GET' && guard !== WRITE) return Promise.reject(new Stop(`internal error: ${method} ${path} did not pass the write guard; refused`));
    const url = new URL(path, target.origin);
    const where = `${method} ${path.split('?')[0]}`;
    const unknown = method === 'GET' ? '' : '; the request MAY have taken effect: run --check, then decide';
    const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
    return new Promise((resolve, reject) => {
      let settled = false;
      let req = null;
      const stop = (message) => {
        if (settled) return;
        settled = true;
        clearTimeout(overall);
        if (req) req.destroy();
        reject(new Stop(`${where}: ${message}`));
      };
      const overall = setTimeout(() => stop(`no complete answer within ${timeoutMs / 1000} s${unknown}`), timeoutMs);
      req = send(url, {
        method,
        rejectUnauthorized: true,
        timeout: timeoutMs,
        headers: {
          Accept: 'application/vnd.github+json',
          'X-GitHub-Api-Version': API_VERSION,
          'User-Agent': 'security-baseline-github-hardening',
          Authorization: `Bearer ${token}`,
          ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': payload.length } : { 'Content-Length': 0 }),
        },
      }, (res) => {
        const chunks = [];
        let size = 0;
        let complete = false;
        res.on('data', (chunk) => {
          size += chunk.length;
          if (size > MAX_BODY_BYTES) return stop('answer larger than 1 MiB; refused');
          chunks.push(chunk);
          return undefined;
        });
        res.on('end', () => {
          complete = true;
          if (settled) return;
          if (res.statusCode >= 300 && res.statusCode < 400) return stop(`refused a redirect (HTTP ${res.statusCode}); no redirect is followed${unknown}`);
          settled = true;
          clearTimeout(overall);
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = text ? JSON.parse(text) : null;
          } catch {
            json = null;
          }
          resolve({ status: res.statusCode, json, headers: res.headers });
          return undefined;
        });
        res.on('error', (error) => stop(`${error.code ?? ''} ${error.message}${unknown}`.replace(/\s+/g, ' ')));
        res.on('close', () => {
          if (!complete) stop(`the connection closed before the answer was complete${unknown}`);
        });
      });
      req.on('timeout', () => stop(`no answer within ${timeoutMs / 1000} s${unknown}`));
      req.on('error', (error) => stop(`${error.code ?? ''} ${error.message}${unknown}`.replace(/\s+/g, ' ')));
      if (payload) req.write(payload);
      req.end();
    });
  };
}

/** GitHub's error message (never a request header), scrubbed and shortened. */
function reason(answer) {
  const parts = [`HTTP ${answer.status}`];
  if (typeof answer.json?.message === 'string') parts.push(answer.json.message);
  return scrub(parts.join(': ')).replace(/\s+/g, ' ').slice(0, 300);
}

const sameText = (a, b) => typeof a === 'string' && typeof b === 'string' && a.toLowerCase() === b.toLowerCase();
export const sameJson = (a, b) => JSON.stringify(sortKeys(a)) === JSON.stringify(sortKeys(b));
function sortKeys(value) {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === 'object') return Object.fromEntries(Object.keys(value).sort().map((k) => [k, sortKeys(value[k])]));
  return value;
}
const keysAre = (object, keys) => object !== null && typeof object === 'object' && !Array.isArray(object)
  && JSON.stringify(Object.keys(object).sort()) === JSON.stringify([...keys].sort());

// --- the target ----------------------------------------------------------------------------------------------------

export const WORKFLOW_BODY = Object.freeze({ default_workflow_permissions: 'read', can_approve_pull_request_reviews: false });
export const ACTIONS_BODY = Object.freeze({ enabled: true, allowed_actions: 'selected', sha_pinning_required: true });
export const FORK_PUBLIC_BODY = Object.freeze({ approval_policy: 'all_external_contributors' });
/**
 * Fork pull requests of a private repository run no workflow. require_approval_for_fork_pr_workflows is left out: it
 * only matters while run_workflows_from_fork_pull_requests is true, and GitHub does not keep true while the runs are
 * off (it read false back after a 204, an owner's run of 25 Dec 2026), so asking for it could never be ok.
 */
export const FORK_PRIVATE_BODY = Object.freeze({
  run_workflows_from_fork_pull_requests: false,
  send_write_tokens_to_workflows: false,
  send_secrets_and_variables: false,
});
/** The field of the private fork setting that the script shows but neither sends nor compares (FORK_PRIVATE_BODY). */
export const FORK_PRIVATE_SHOWN_ONLY = 'require_approval_for_fork_pr_workflows';
export const SECURITY_BODY = Object.freeze({
  security_and_analysis: { secret_scanning: { status: 'enabled' }, secret_scanning_push_protection: { status: 'enabled' } },
});

export function selectedActionsBody(cfg) {
  return { github_owned_allowed: true, verified_allowed: false, patterns_allowed: [...cfg.allowedActionPatterns] };
}

/** The target and ref patterns of the ruleset of `kind` in repository `repoName`. */
export function rulesetSpec(cfg, repoName, kind) {
  const ruleset = repoConfig(cfg, repoName)?.rulesets?.[kind];
  if (!ruleset) throw new Stop(`internal error: no ruleset ${kind} in ${repoName}`);
  if (kind === 'tags') return { target: 'tag', include: [...ruleset.patterns] };
  return { target: 'branch', include: ['~DEFAULT_BRANCH'] };
}
/**
 * The rule types each kind of ruleset must hold. The default branch has two rulesets when it needs approvals, because
 * bypass actors are set per ruleset ("you can allow certain users to bypass the rules in the ruleset"; "if multiple
 * rulesets target the same branch or tag in a repository, the rules in each of these rulesets are aggregated",
 * https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets):
 * protection, without any bypass: a pull request (no approval), the required check, no force push, no deletion;
 * review, with the configured bypass: the approval rules. Tags: no update, force push or deletion; creating a tag
 * stays possible. Minimal: no force push, no deletion.
 */
export const RULE_TYPES = Object.freeze({
  protection: ['deletion', 'non_fast_forward', 'pull_request', 'required_status_checks'],
  review: ['pull_request'],
  tags: ['deletion', 'non_fast_forward', 'update'],
  minimal: ['deletion', 'non_fast_forward'],
});
/** The one bypass a ruleset may have: organization owners, in the review ruleset, only through a pull request. */
export const REVIEW_BYPASS = Object.freeze([Object.freeze({ actor_id: null, actor_type: 'OrganizationAdmin', bypass_mode: 'pull_request' })]);

/**
 * The hardened rule of `type` in a ruleset of `kind`, built over the rule of the same type that the ruleset holds now
 * (`current`, or null). Nothing stricter that the ruleset holds is weakened: a higher approval count, a review setting
 * that is on, every required check and the strict policy stay. The review ruleset needs at least one approval and the
 * review settings on; the protection ruleset needs at least a pull request, because the approvals live in the review
 * ruleset, which the owner may bypass. The required check is added to the ones already required.
 */
export function hardenedRule(type, current, cfg, checkAppId, kind) {
  const now = current?.parameters ?? {};
  switch (type) {
    case 'deletion':
    case 'non_fast_forward':
    case 'creation':
      return { type };
    case 'update':
      return { type, parameters: { update_allows_fetch_and_merge: false } };
    case 'pull_request': {
      // The protection ruleset asks at least for a pull request; the approvals are the review ruleset's (with its
      // bypass). In both, a stricter value that the ruleset holds now stays: a higher count, a setting that is on.
      const count = Number.isSafeInteger(now.required_approving_review_count) ? now.required_approving_review_count : 0;
      const review = kind !== 'protection';
      return {
        type,
        parameters: {
          ...now,
          required_approving_review_count: Math.max(review ? 1 : 0, count),
          dismiss_stale_reviews_on_push: review || now.dismiss_stale_reviews_on_push === true,
          require_code_owner_review: review || now.require_code_owner_review === true,
          require_last_push_approval: review || now.require_last_push_approval === true,
          required_review_thread_resolution: now.required_review_thread_resolution === true,
        },
      };
    }
    case 'required_status_checks': {
      const checks = Array.isArray(now.required_status_checks) ? now.required_status_checks.filter((c) => c?.context !== cfg.requiredCheck.context) : [];
      return {
        type,
        parameters: {
          ...now,
          strict_required_status_checks_policy: now.strict_required_status_checks_policy === true,
          required_status_checks: [...checks, { context: cfg.requiredCheck.context, integration_id: checkAppId }],
        },
      };
    }
    default:
      throw new Stop(`internal error: no rule ${type}`);
  }
}

const byType = (a, b) => (a.type < b.type ? -1 : a.type > b.type ? 1 : 0);

/** A rule as compared and sent: its type, and its parameters when it has any. */
function plainRule(rule) {
  return rule.parameters && Object.keys(rule.parameters).length ? { type: rule.type, parameters: rule.parameters } : { type: rule.type };
}

/**
 * A rule in the form the comparison uses. The update rule without update_allows_fetch_and_merge, or with it false, is
 * the same rule: GitHub reads a tag ruleset back with the update rule without parameters after it was created with
 * {update_allows_fetch_and_merge: false} (an owner's run of 25 Dec 2026). The reference lists parameters of the update
 * rule as optional, https://docs.github.com/en/rest/repos/rules#create-a-repository-ruleset. Only true (a branch may
 * pull from its upstream) is a different rule.
 */
function comparableRule(rule) {
  if (rule.type !== 'update' || !rule.parameters) return rule;
  const { update_allows_fetch_and_merge: fetchAndMerge, ...rest } = rule.parameters;
  return plainRule({ type: rule.type, parameters: fetchAndMerge === true ? rule.parameters : rest });
}

/** A ruleset in the shape of rulesetBody() in the form the comparison uses (comparableRule()); never sent. */
export function rulesetComparable(ruleset) {
  return { ...ruleset, rules: (ruleset.rules ?? []).map(comparableRule) };
}

/** Whether the ruleset read (`current`, as GitHub answers it) already is the body this run would send. */
export function rulesetIsTarget(current, body) {
  return sameJson(rulesetComparable(rulesetNow(current)), rulesetComparable(body));
}

/**
 * The body of the create (current null) or update of the ruleset of `kind` in repository `repoName`. A rule of another
 * type that the ruleset holds now stays as it is: the script removes no rule. The patterns the ruleset excludes are
 * dropped (an exclusion can only narrow it) and bypass_actors is exactly the configured list of this ruleset.
 */
export function rulesetBody(cfg, repoName, kind, current, checkAppId) {
  const spec = rulesetSpec(cfg, repoName, kind);
  const configured = repoConfig(cfg, repoName).rulesets[kind];
  const currentRules = Array.isArray(current?.rules) ? current.rules : [];
  const rules = RULE_TYPES[kind].map((type) => hardenedRule(type, currentRules.find((r) => r.type === type) ?? null, cfg, checkAppId, kind));
  for (const rule of currentRules) if (!RULE_TYPES[kind].includes(rule.type)) rules.push(plainRule(rule));
  const include = [...spec.include];
  for (const pattern of current?.conditions?.ref_name?.include ?? []) if (!include.includes(pattern)) include.push(pattern);
  return {
    name: configured.name,
    target: spec.target,
    enforcement: 'active',
    bypass_actors: configured.bypassActors.map((a) => ({ ...a })),
    conditions: { ref_name: { include, exclude: [] } },
    rules: rules.map(plainRule).sort(byType),
  };
}

/** The ruleset as GitHub answers it, in the shape of rulesetBody(), for the comparison. */
export function rulesetNow(current) {
  return {
    name: current.name,
    target: current.target,
    enforcement: current.enforcement,
    // actor_id is "Ignored for OrganizationAdmin" (rules reference); GitHub may answer a number there.
    bypass_actors: Array.isArray(current.bypass_actors) ? current.bypass_actors.map((a) => (a?.actor_type === 'OrganizationAdmin' ? { ...a, actor_id: null } : a)) : current.bypass_actors,
    conditions: { ref_name: { include: current.conditions?.ref_name?.include ?? [], exclude: current.conditions?.ref_name?.exclude ?? [] } },
    rules: (current.rules ?? []).map(plainRule).sort(byType),
  };
}

/**
 * Why the existing ruleset `current` cannot be made the ruleset of `kind` without weakening it, or null. Refused: a
 * ruleset of another target (branch or tag) than the kind's; and, on a ruleset that holds any rule other than
 * pull_request, a configured bypass actor that it does not already have with that mode or with "always" (the bypass
 * would reach the required check or the history rules). Ref patterns are no conflict: rulesetBody() keeps every
 * pattern the ruleset has and only adds the kind's. readState() shows a conflict as one manual row and plans no write
 * for that ruleset; the write guard refuses one anyway.
 */
export function rulesetConflict(cfg, repoName, kind, current) {
  if (!current) return null;
  const spec = rulesetSpec(cfg, repoName, kind);
  if (current.target !== spec.target) return `it is a ${current.target ?? 'no-target'} ruleset, ${kind} is a ${spec.target} ruleset`;
  const otherRules = (current.rules ?? []).some((r) => r?.type !== 'pull_request');
  const have = Array.isArray(current.bypass_actors) ? current.bypass_actors : [];
  const added = repoConfig(cfg, repoName).rulesets[kind].bypassActors.filter((a) => !have.some((h) => h?.actor_type === a.actor_type
    && (a.actor_type === 'OrganizationAdmin' || h?.actor_id === a.actor_id) && (h?.bypass_mode === a.bypass_mode || h?.bypass_mode === 'always')));
  if (otherRules && added.length) return `the configured bypass ${JSON.stringify(added)} would reach its rules other than pull_request`;
  return null;
}

// --- the write guard -----------------------------------------------------------------------------------------------

/**
 * The one decision about writes: returns null when the request is allowed, else the reason for refusing it. Allowed are
 * only these shapes, without a query string, only in an applying run and only for a stage it names (ids.stages, see
 * stageOf()), each at most once (ids.sent; a ruleset create once per repository and name), and only after this run
 * read the setting (ids.read) and found it different. {org} is cfg.organization.login; {repo} a repository of the
 * configuration, for the settings only one with "settings": true:
 *   PUT   /orgs/{org}/actions/permissions/workflow                   exactly WORKFLOW_BODY
 *   PUT   /repos/{org}/{repo}/actions/permissions/workflow           exactly WORKFLOW_BODY
 *   PUT   /repos/{org}/{repo}/actions/permissions                    exactly ACTIONS_BODY, only when this run read
 *                                                                    Actions of {repo} as enabled
 *   PUT   /repos/{org}/{repo}/actions/permissions/selected-actions   exactly selectedActionsBody(), only after
 *                                                                    allowed_actions of {repo} is selected (read so, or
 *                                                                    set by this run with 204)
 *   PUT   /repos/{org}/{repo}/actions/permissions/fork-pr-workflows-private-repos
 *                                                                    exactly FORK_PRIVATE_BODY, only when this run read
 *                                                                    {repo} as private
 *   PUT   /repos/{org}/{repo}/actions/permissions/fork-pr-contributor-approval
 *                                                                    exactly FORK_PUBLIC_BODY, only when this run read
 *                                                                    {repo} as public
 *   PATCH /repos/{org}/{repo}                                        exactly SECURITY_BODY
 *   POST  /repos/{org}/{repo}/rulesets                               a ruleset {repo} configures, only when this run
 *                                                                    found none of that name; body exactly
 *                                                                    rulesetBody(null)
 *   PUT   /repos/{org}/{repo}/rulesets/{id}                          {id} the one this run found under that name in
 *                                                                    {repo}; body exactly rulesetBody(the ruleset read)
 * Every ruleset body also has enforcement active, exactly the configured bypass actors of that ruleset (none, but in a
 * review ruleset at most REVIEW_BYPASS) and every rule type of RULE_TYPES. Every other method (DELETE included), path,
 * body, repository or mode is refused.
 */
export function writeAllowed(method, path, body, ids, cfg) {
  if (typeof path !== 'string' || !path.startsWith('/') || /[?#%\\\s]|\/\/|\/\.\.?(\/|$)/.test(path)) return `path ${path} is not a plain path`;
  if (ids?.mode !== 'apply') return `${method} ${path} is not allowed in mode ${ids?.mode}`;
  const stage = stageOf(method, path);
  if (stage && !ids.stages?.has(stage)) return `stage ${stage} is not named in this run (--only ${stage})`;
  if (ids.stages?.has('rulesets') && ids.stages.has('actions')) return 'the rulesets never share a run with the Actions policy';
  if (ids.sent?.has(sentKey(method, path, body))) return 'already sent in this run';
  const org = cfg.organization.login;
  const exact = (expected, settingKey) => {
    if (!ids.read?.has(settingKey)) return `this run did not read ${settingKey}`;
    if (ids.read.get(settingKey) === 'ok') return `${settingKey} is already as the target`;
    return sameJson(body, expected) && keysAre(body, Object.keys(expected)) ? null : `the body is not exactly the target of ${settingKey}`;
  };
  if (method === 'PUT' && path === `/orgs/${org}/actions/permissions/workflow`) return exact(WORKFLOW_BODY, 'org.workflow');

  const rulesetPath = /^\/repos\/([^/]+)\/([^/]+)\/rulesets(?:\/([0-9]+))?$/.exec(path);
  if (rulesetPath && (method === 'POST' || method === 'PUT') && (method === 'POST') === (rulesetPath[3] === undefined)) {
    if (rulesetPath[1] !== org) return 'not the configured organization';
    const repoName = rulesetPath[2];
    const repo = repoConfig(cfg, repoName);
    const kind = repo ? kindsOf(repo).find((k) => repo.rulesets[k].name === body?.name) : undefined;
    if (!kind) {
      const elsewhere = cfg.repositories.some((r) => kindsOf(r).some((k) => r.rulesets[k].name === body?.name));
      return elsewhere ? `the ruleset ${body?.name} does not belong to ${repoName}` : 'the body names no ruleset of the configuration';
    }
    const found = ids.rulesets?.[rulesetKey(repoName, kind)];
    if (found === undefined) return `this run did not read the rulesets of ${repoName}`;
    if (!Number.isSafeInteger(ids.checkAppId)) return 'this run did not resolve the App of the required check';
    if (method === 'POST' && found !== null) return `a ruleset named ${body.name} exists; it is updated, not created again`;
    if (method === 'PUT' && (found === null || String(found.id) !== rulesetPath[3])) return 'not the ruleset this run found under that name';
    const conflict = rulesetConflict(cfg, repoName, kind, found);
    if (conflict) return `the ruleset ${body.name} would be weakened: ${conflict}`;
    if (body.enforcement !== 'active' || !sameJson(body.bypass_actors, repo.rulesets[kind].bypassActors)) return 'a ruleset must be active with exactly the configured bypass actors';
    // Independent of the configuration: only a review ruleset may have a bypass, and only organization owners through a pull request.
    if (kind !== 'review' && body.bypass_actors.length) return `ruleset ${kind} may have no bypass`;
    if (kind === 'review' && body.bypass_actors.length && !sameJson(body.bypass_actors, REVIEW_BYPASS)) return 'the review ruleset may have only organization owners through a pull request as bypass';
    if (!Array.isArray(body.rules) || RULE_TYPES[kind].some((t) => !body.rules.some((r) => r?.type === t))) return 'a ruleset must hold every rule of the target';
    const expected = rulesetBody(cfg, repoName, kind, found, ids.checkAppId);
    if (found !== null && rulesetIsTarget(found, expected)) return `${kind} of ${repoName} is already as the target`;
    return sameJson(body, expected) && keysAre(body, Object.keys(expected)) ? null : `the body is not exactly the target of ruleset ${kind} of ${repoName}`;
  }

  const settingsPath = /^\/repos\/([^/]+)\/([^/]+)(\/actions\/permissions(?:\/([a-z-]+))?)?$/.exec(path);
  if (settingsPath && settingsPath[1] === org && repoConfig(cfg, settingsPath[2])?.settings === true) {
    const name = settingsPath[2];
    const known = ids.repos?.[name] ?? {};
    const sub = settingsPath[3] === undefined ? null : (settingsPath[4] ?? '');
    if (method === 'PUT' && sub === 'workflow') return exact(WORKFLOW_BODY, `${name}:workflow`);
    if (method === 'PUT' && sub === '') {
      if (known.actionsEnabled !== true) return 'this run did not read Actions as enabled; the script does not enable Actions';
      return exact(ACTIONS_BODY, `${name}:actions`);
    }
    if (method === 'PUT' && sub === 'selected-actions') {
      if (known.allowedSelected !== true) return 'allowed_actions is not selected';
      return exact(selectedActionsBody(cfg), `${name}:selectedActions`);
    }
    if (method === 'PUT' && sub === 'fork-pr-workflows-private-repos') {
      if (known.private !== true) return 'this run did not read the repository as private';
      return exact(FORK_PRIVATE_BODY, `${name}:fork`);
    }
    if (method === 'PUT' && sub === 'fork-pr-contributor-approval') {
      if (known.private !== false) return 'this run did not read the repository as public';
      return exact(FORK_PUBLIC_BODY, `${name}:fork`);
    }
    if (method === 'PATCH' && sub === null) return exact(SECURITY_BODY, `${name}:security`);
  }
  return `${method} ${path} is not a shape this script writes`;
}

/** What "sent once" counts: the method and path, and for the create of a ruleset also its name (two share the path). */
function sentKey(method, path, body) {
  return method === 'POST' && path.endsWith('/rulesets') ? `${method} ${path} ${body?.name}` : `${method} ${path}`;
}

/** Every non-GET request goes through here: the guard decides, the request is marked sent, then it goes out. */
export async function guarded(api, ids, cfg, method, path, body, { token }) {
  const refused = writeAllowed(method, path, body, ids, cfg);
  if (refused) throw new Stop(`write guard: refused ${method} ${path}: ${refused}; nothing more is changed`);
  ids.sent.add(sentKey(method, path, body));
  return api(method, path, { body, token, guard: WRITE });
}

// --- reading the state ---------------------------------------------------------------------------------------------

const MANUAL_PAT = 'Organization settings > Personal access tokens > Settings';

/**
 * The rows and changes of the Actions and security settings of one repository with "settings": true: `repoName` from
 * the configuration, `repo` as GitHub answered it (readRepository() checked its ids).
 */
async function readRepositorySettings(api, token, cfg, repoName, repo, state, row, changes) {
  const org = cfg.organization.login;
  const repoPath = `/repos/${org}/${repoName}`;
  const known = { private: repo.private, actionsEnabled: null, allowedSelected: null };
  state.repos[repoName] = known;
  const show = (value) => (value === undefined ? 'not returned' : JSON.stringify(value));
  const unreadable = (setting, answer, target) => row(setting, reason(answer), target, 'unreadable');
  row(`${repoName}: visibility`, repo.private ? 'private' : 'public', 'as it is (not changed)', 'info');

  const sa = repo.security_and_analysis;
  const saNow = { secret_scanning: sa?.secret_scanning?.status, secret_scanning_push_protection: sa?.secret_scanning_push_protection?.status };
  const saOk = saNow.secret_scanning === 'enabled' && saNow.secret_scanning_push_protection === 'enabled';
  row(`${repoName}: secret scanning, push protection`, sa ? show(saNow) : 'not returned', '{"secret_scanning":"enabled","secret_scanning_push_protection":"enabled"}', saOk ? 'ok' : 'differs', `${repoName}:security`);
  if (!saOk) changes.push({ setting: `${repoName}: secret scanning, push protection`, method: 'PATCH', path: repoPath, body: JSON.parse(JSON.stringify(SECURITY_BODY)) });

  const wf = await api('GET', `${repoPath}/actions/permissions/workflow`, { token });
  if (wf.status === 200) {
    const now = { default_workflow_permissions: wf.json?.default_workflow_permissions, can_approve_pull_request_reviews: wf.json?.can_approve_pull_request_reviews };
    const ok = sameJson(now, WORKFLOW_BODY);
    row(`${repoName}: workflow token permissions`, show(now), JSON.stringify(WORKFLOW_BODY), ok ? 'ok' : 'differs', `${repoName}:workflow`);
    if (!ok) changes.push({ setting: `${repoName}: workflow token permissions`, method: 'PUT', path: `${repoPath}/actions/permissions/workflow`, body: { ...WORKFLOW_BODY } });
  } else unreadable(`${repoName}: workflow token permissions`, wf, JSON.stringify(WORKFLOW_BODY));

  const perms = await api('GET', `${repoPath}/actions/permissions`, { token });
  let selectedPlanned = false;
  if (perms.status === 200) {
    const now = { enabled: perms.json?.enabled, allowed_actions: perms.json?.allowed_actions, sha_pinning_required: perms.json?.sha_pinning_required };
    known.actionsEnabled = now.enabled === true;
    known.allowedSelected = now.allowed_actions === 'selected';
    if (now.enabled !== true) {
      row(`${repoName}: Actions policy`, show(now), `${JSON.stringify(ACTIONS_BODY)}; Actions are off and the script does not turn them on`, 'manual');
    } else {
      const ok = sameJson(now, ACTIONS_BODY);
      row(`${repoName}: Actions policy`, show(now), JSON.stringify(ACTIONS_BODY), ok ? 'ok' : 'differs', `${repoName}:actions`);
      if (!ok) {
        changes.push({ setting: `${repoName}: Actions policy`, method: 'PUT', path: `${repoPath}/actions/permissions`, body: { ...ACTIONS_BODY }, setsSelected: repoName });
        selectedPlanned = !known.allowedSelected;
      }
    }
  } else unreadable(`${repoName}: Actions policy`, perms, JSON.stringify(ACTIONS_BODY));

  const target = selectedActionsBody(cfg);
  if (known.allowedSelected) {
    const sel = await api('GET', `${repoPath}/actions/permissions/selected-actions`, { token });
    if (sel.status === 200) {
      const now = { github_owned_allowed: sel.json?.github_owned_allowed, verified_allowed: sel.json?.verified_allowed, patterns_allowed: sel.json?.patterns_allowed };
      const ok = sameJson({ ...now, patterns_allowed: [...(now.patterns_allowed ?? [])].sort() }, { ...target, patterns_allowed: [...target.patterns_allowed].sort() });
      row(`${repoName}: allowed actions`, show(now), JSON.stringify(target), ok ? 'ok' : 'differs', `${repoName}:selectedActions`);
      if (!ok) changes.push({ setting: `${repoName}: allowed actions`, method: 'PUT', path: `${repoPath}/actions/permissions/selected-actions`, body: target });
    } else unreadable(`${repoName}: allowed actions`, sel, JSON.stringify(target));
  } else if (selectedPlanned) {
    row(`${repoName}: allowed actions`, 'allowed_actions is not selected yet', JSON.stringify(target), 'differs', `${repoName}:selectedActions`);
    changes.push({ setting: `${repoName}: allowed actions`, method: 'PUT', path: `${repoPath}/actions/permissions/selected-actions`, body: target, after: `${repoName}: Actions policy` });
  } else if (known.actionsEnabled !== null) {
    row(`${repoName}: allowed actions`, 'allowed_actions is not selected', JSON.stringify(target), known.actionsEnabled ? 'differs' : 'manual');
  }

  const forkPath = repo.private ? `${repoPath}/actions/permissions/fork-pr-workflows-private-repos` : `${repoPath}/actions/permissions/fork-pr-contributor-approval`;
  const forkTarget = repo.private ? FORK_PRIVATE_BODY : FORK_PUBLIC_BODY;
  const fork = await api('GET', forkPath, { token });
  const forkSetting = `${repoName}: workflows of fork pull requests`;
  if (fork.status === 200) {
    const now = Object.fromEntries(Object.keys(forkTarget).map((k) => [k, fork.json?.[k]]));
    const ok = sameJson(now, forkTarget);
    const shown = repo.private ? { ...now, [FORK_PRIVATE_SHOWN_ONLY]: fork.json?.[FORK_PRIVATE_SHOWN_ONLY] } : now;
    const targetText = repo.private
      ? `${JSON.stringify(forkTarget)}; ${FORK_PRIVATE_SHOWN_ONLY} not compared: no fork workflow runs, so none needs approval, and GitHub was observed (25. 12. 2026) to read it back false while the runs are off`
      : JSON.stringify(forkTarget);
    row(forkSetting, show(shown), targetText, ok ? 'ok' : 'differs', `${repoName}:fork`);
    if (!ok) changes.push({ setting: forkSetting, method: 'PUT', path: forkPath, body: { ...forkTarget } });
  } else unreadable(forkSetting, fork, JSON.stringify(forkTarget));
}

/** Reads a repository and checks its ids; refuses the run when GitHub names another repository. */
async function readRepository(api, token, cfg, repo) {
  const org = cfg.organization.login;
  const answer = await api('GET', `/repos/${org}/${repo.name}`, { token });
  if (answer.status !== 200) return { answer, json: null };
  const json = answer.json;
  if (json?.id !== repo.id || json?.owner?.id !== cfg.organization.id) throw new Stop(`the repository ${org}/${repo.name} answers id ${json?.id ?? 'none'} (owner ${json?.owner?.id ?? 'none'}), not ${repo.id} of ${cfg.organization.id}; refused, nothing changed`);
  if (typeof json.private !== 'boolean') throw new Stop(`the repository ${org}/${repo.name} does not say whether it is private; refused, nothing changed`);
  return { answer, json };
}

/**
 * Reads everything; returns { rows, changes, state }. A row: { setting, current, target, status } with status ok,
 * info, differs, manual or unreadable. A change: { setting, method, path, body, after } (after: the change it waits for).
 * The order of the rows: the organization; the settings of each repository with "settings": true; each repository's
 * rulesets; each repository's manual notes; each repository's CODEOWNERS.
 */
async function readState(api, token, cfg, login) {
  const org = cfg.organization.login;
  const rows = [];
  const changes = [];
  const read = new Map();
  const state = { read, rulesets: {}, checkAppId: null, repos: {} };
  const row = (setting, current, target, status, settingKey) => {
    rows.push({ setting, current, target, status });
    if (settingKey) read.set(settingKey, status);
  };
  const show = (value) => (value === undefined ? 'not returned' : JSON.stringify(value));
  const unreadable = (setting, answer, target) => row(setting, reason(answer), target, 'unreadable');

  // The organization: its plan, 2FA (read only), the default workflow permissions.
  const orgAnswer = await api('GET', `/orgs/${org}`, { token });
  if (orgAnswer.status !== 200) throw new Stop(`the organization ${org}: ${reason(orgAnswer)}; refused, nothing changed`);
  if (orgAnswer.json?.id !== cfg.organization.id || !sameText(orgAnswer.json?.login, org)) {
    throw new Stop(`the organization ${org} answers id ${orgAnswer.json?.id ?? 'none'}, not ${cfg.organization.id} (organization.id of the configuration); refused, nothing changed`);
  }
  row(`org ${org}: plan`, show(orgAnswer.json.plan?.name), 'team or enterprise (rulesets and secret scanning of a private repository)', 'info');
  const tfa = orgAnswer.json.two_factor_requirement_enabled;
  row(`org ${org}: two-factor authentication required`, show(tfa), 'true (set by hand: Organization settings > Authentication security; it removes members without 2FA)', tfa === true ? 'ok' : 'manual');
  row(`org ${org}: fine-grained tokens need approval`, 'no REST API', `on (${MANUAL_PAT} > Fine-grained tokens)`, 'manual');
  row(`org ${org}: fine-grained tokens maximum lifetime`, 'no REST API', `set, e.g. 90 days (${MANUAL_PAT} > Fine-grained tokens)`, 'manual');
  row(`org ${org}: classic tokens`, 'no REST API', `restricted (${MANUAL_PAT} > Tokens (classic))`, 'manual');
  const orgWorkflow = await api('GET', `/orgs/${org}/actions/permissions/workflow`, { token });
  if (orgWorkflow.status === 200) {
    const now = { default_workflow_permissions: orgWorkflow.json?.default_workflow_permissions, can_approve_pull_request_reviews: orgWorkflow.json?.can_approve_pull_request_reviews };
    const ok = sameJson(now, WORKFLOW_BODY);
    row(`org ${org}: workflow token permissions`, show(now), JSON.stringify(WORKFLOW_BODY), ok ? 'ok' : 'differs', 'org.workflow');
    if (!ok) changes.push({ setting: `org ${org}: workflow token permissions`, method: 'PUT', path: `/orgs/${org}/actions/permissions/workflow`, body: { ...WORKFLOW_BODY }, needsScope: 'admin:org' });
  } else unreadable(`org ${org}: workflow token permissions`, orgWorkflow, JSON.stringify(WORKFLOW_BODY));
  // The organization's setting is the default of every repository of the organization: the stage org affects them all.
  const orgRepos = await api('GET', `/orgs/${org}/repos?type=all&per_page=100`, { token });
  const affected = `org ${org}: repositories the stage org affects`;
  if (orgRepos.status === 200 && Array.isArray(orgRepos.json)) {
    const names = orgRepos.json.map((r) => r?.name).filter((n) => typeof n === 'string').sort();
    row(affected, `${names.length}${names.length >= 100 ? '+ (first page)' : ''}: ${names.join(', ')}`, 'every repository of the organization (--only org)', 'info');
  } else unreadable(affected, orgRepos, 'every repository of the organization (--only org)');

  // The repositories whose settings are managed: each must be readable, or the run is refused.
  const readable = new Map();
  for (const repoCfg of cfg.repositories.filter((r) => r.settings === true)) {
    const { answer, json } = await readRepository(api, token, cfg, repoCfg);
    if (!json) throw new Stop(`the repository ${org}/${repoCfg.name}: ${reason(answer)}; refused, nothing changed`);
    readable.set(repoCfg.name, json);
    await readRepositorySettings(api, token, cfg, repoCfg.name, json, state, row, changes);
  }

  // The App of the required check.
  const app = await api('GET', `/apps/${cfg.requiredCheck.appSlug}`, { token });
  if (app.status === 200 && Number.isSafeInteger(app.json?.id) && app.json?.slug === cfg.requiredCheck.appSlug) state.checkAppId = app.json.id;
  else throw new Stop(`the App ${cfg.requiredCheck.appSlug} of the required check: ${app.status === 200 ? 'no id or another slug' : reason(app)}; refused, nothing changed`);

  // The other repositories: one that cannot be read is an unreadable row, and its rulesets are not read.
  for (const repoCfg of cfg.repositories.filter((r) => r.settings !== true)) {
    const { answer, json } = await readRepository(api, token, cfg, repoCfg);
    if (json) readable.set(repoCfg.name, json);
    else row(`${repoCfg.name}: repository`, reason(answer), 'exists', 'unreadable');
  }

  // The rulesets of every readable repository.
  for (const repoCfg of cfg.repositories.filter((r) => readable.has(r.name) && kindsOf(r).length)) {
    const repoName = repoCfg.name;
    const kinds = kindsOf(repoCfg);
    const list = await api('GET', `/repos/${org}/${repoName}/rulesets?includes_parents=false&per_page=100`, { token });
    if (list.status !== 200 || !Array.isArray(list.json)) {
      for (const k of kinds) row(`${repoName}: ruleset "${repoCfg.rulesets[k].name}"`, reason(list), describeTarget(cfg, repoName, k), 'unreadable');
      continue;
    }
    if (list.json.length >= 100) throw new Stop(`${repoName} has 100 rulesets or more; more than this script expects, refused`);
    for (const k of kinds) {
      const name = repoCfg.rulesets[k].name;
      const setting = `${repoName}: ruleset "${name}"`;
      const named = list.json.filter((r) => r?.name === name);
      if (named.length > 1) throw new Stop(`${repoName} has ${named.length} rulesets named "${name}"; refused, nothing changed`);
      if (!named.length) {
        state.rulesets[rulesetKey(repoName, k)] = null;
        row(setting, 'missing', describeTarget(cfg, repoName, k), 'differs');
        changes.push({ setting, method: 'POST', path: `/repos/${org}/${repoName}/rulesets`, body: rulesetBody(cfg, repoName, k, null, state.checkAppId) });
        continue;
      }
      const one = await api('GET', `/repos/${org}/${repoName}/rulesets/${named[0].id}`, { token });
      if (one.status !== 200 || !Number.isSafeInteger(one.json?.id) || one.json.id !== named[0].id) {
        row(setting, reason(one), describeTarget(cfg, repoName, k), 'unreadable');
        continue;
      }
      const types = (one.json.rules ?? []).map((r) => r?.type);
      if (types.some((t) => typeof t !== 'string') || new Set(types).size !== types.length) throw new Stop(`${setting} holds a rule without a type or a type twice; refused, nothing changed`);
      state.rulesets[rulesetKey(repoName, k)] = one.json;
      const conflict = rulesetConflict(cfg, repoName, k, one.json);
      if (conflict) {
        rows.push({ setting, current: `not changed: it cannot become the ruleset ${k} without weakening it: ${conflict}`, target: `${describeTarget(cfg, repoName, k)}; name another ruleset in the configuration`, status: 'manual', conflict: true });
        continue;
      }
      const body = rulesetBody(cfg, repoName, k, one.json, state.checkAppId);
      const ok = rulesetIsTarget(one.json, body);
      row(setting, ok ? 'as the target' : rulesetDifference(rulesetComparable(rulesetNow(one.json)), rulesetComparable(body)), describeTarget(cfg, repoName, k), ok ? 'ok' : 'differs');
      if (!ok) changes.push({ setting, method: 'PUT', path: `/repos/${org}/${repoName}/rulesets/${one.json.id}`, body });
    }
  }

  // The manual notes of the configuration: settings that the script neither reads nor sets.
  for (const repoCfg of cfg.repositories.filter((r) => readable.has(r.name))) {
    for (const note of repoCfg.manual ?? []) row(`${repoCfg.name}: ${note.setting}`, note.current, note.target, 'manual');
  }

  // CODEOWNERS on the default branch: read only; the file changes through a pull request.
  for (const repoCfg of cfg.repositories.filter((r) => r.codeowners && readable.has(r.name))) {
    const repoName = repoCfg.name;
    const co = repoCfg.codeowners;
    const branch = readable.get(repoName).default_branch;
    const answer = await api('GET', `/repos/${org}/${repoName}/contents/${co.file}`, { token });
    const coTarget = `${co.paths.join(', ')} owned by @${co.owner}`;
    if (!sameText(login, co.owner)) row(`${repoName}: code owner`, `signed in as ${login}`, `@${co.owner} (codeowners.owner)`, 'manual');
    if (answer.status === 200 && answer.json?.encoding === 'base64' && typeof answer.json.content === 'string') {
      const problems = codeownersProblems(Buffer.from(answer.json.content.replace(/\s/g, ''), 'base64').toString('utf8'), co);
      row(`${repoName}: ${co.file} on ${branch}`, problems.length ? problems.join('; ') : 'as the target', `${coTarget} (a pull request changes it)`, problems.length ? 'manual' : 'ok');
    } else if (answer.status === 404) row(`${repoName}: ${co.file} on ${branch}`, 'missing', `${coTarget} (a pull request adds it)`, 'manual');
    else unreadable(`${repoName}: ${co.file}`, answer, coTarget);
  }

  return { rows, changes, state };
}

export function describeTarget(cfg, repoName, kind) {
  const spec = rulesetSpec(cfg, repoName, kind);
  const actors = repoConfig(cfg, repoName).rulesets[kind].bypassActors;
  const bypass = actors.length ? `bypass ${actors.map((a) => `${a.actor_type} (${a.bypass_mode})`).join(', ')}` : 'no bypass';
  const what = {
    protection: `pull request (no approval), check "${cfg.requiredCheck.context}" of ${cfg.requiredCheck.appSlug}, no force push, no deletion`,
    review: 'pull request with >= 1 approval, last push approved by another, stale approvals dismissed, code owners',
    tags: 'no update, force push or deletion (creation allowed)',
    minimal: 'no force push, no deletion',
  }[kind];
  return `active ${spec.target} ruleset on ${spec.include.join(', ')}: ${what}; ${bypass}`;
}

/** A short description of what differs between the ruleset read and the target. */
function rulesetDifference(now, target) {
  const parts = [];
  for (const field of ['target', 'enforcement', 'bypass_actors', 'conditions']) if (!sameJson(now[field], target[field])) parts.push(`${field} ${JSON.stringify(now[field] ?? null)}`);
  for (const rule of target.rules) {
    const have = now.rules.find((r) => r.type === rule.type);
    if (!have) parts.push(`no ${rule.type}`);
    else if (!sameJson(have, rule)) parts.push(`${rule.type} ${JSON.stringify(have.parameters ?? {})}`);
  }
  return parts.join('; ') || 'differs';
}

/** What the CODEOWNERS text lacks against `codeowners` of a repository: every path owned by exactly @<owner>. */
export function codeownersProblems(text, codeowners) {
  const login = codeowners.owner;
  const owners = new Map();
  for (const raw of text.split('\n')) {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line) continue;
    const [path, ...who] = line.split(/\s+/);
    owners.set(path, who);
  }
  const problems = [];
  for (const path of codeowners.paths) {
    const who = owners.get(path);
    if (!who) problems.push(`${path} missing`);
    else if (who.length !== 1 || !sameText(who[0], `@${login}`)) problems.push(`${path} owned by ${who.join(' ') || 'nobody'}`);
  }
  return problems;
}

// --- the workflows of a repository (offline) -----------------------------------------------------------------------

/** Whether `ref` matches a pattern of allowedActionPatterns as GitHub reads it: `*` matches anything, the rest literally. */
export function patternMatches(pattern, ref) {
  const parts = pattern.split('*');
  if (parts.length === 1) return ref === pattern;
  if (!ref.startsWith(parts[0])) return false;
  let at = parts[0].length;
  for (const part of parts.slice(1, -1)) {
    const found = ref.indexOf(part, at);
    if (found < 0) return false;
    at = found + part.length;
  }
  const last = parts.at(-1);
  return ref.length - last.length >= at && ref.endsWith(last);
}

/** A YAML line without its comment: a `#` at the start or after a space, outside quotes. */
function withoutComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (quote) {
      if (quote === '"' && ch === '\\') i += 1;
      else if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") quote = ch;
    else if (ch === '#' && (i === 0 || /\s/.test(line[i - 1]))) return line.slice(0, i);
  }
  return line;
}

/** The entries of a flow mapping's inside, split at commas outside quotes; null when a quote is left open. */
function flowEntries(inside) {
  const entries = [];
  let quote = null;
  let start = 0;
  for (let i = 0; i < inside.length; i += 1) {
    const ch = inside[i];
    if (quote) {
      if (quote === '"' && ch === '\\') i += 1;
      else if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") quote = ch;
    else if (ch === ',') {
      entries.push(inside.slice(start, i));
      start = i + 1;
    }
  }
  if (quote) return null;
  entries.push(inside.slice(start));
  return entries;
}

const USES_KEY = /(?:^|[\s{,[])['"]?uses['"]?\s*:/g;

/**
 * The references of every `uses` key of a YAML text, one per key; null for a key this cannot read. A block key
 * (`uses: ref`) and a one-line flow mapping (`- {name: x, uses: ref}`) are read; any other flow collection that holds
 * a `uses` key (a flow sequence, a nested or multi-line flow) is null, so that the check fails closed.
 */
function usesOf(text) {
  const refs = [];
  for (const raw of text.split('\n')) {
    const line = withoutComment(raw);
    const keys = [...line.matchAll(USES_KEY)];
    if (!keys.length) continue;
    const flowAt = line.search(/[[{]/);
    if (flowAt >= 0 && flowAt < keys[0].index + keys[0][0].length) {
      const mapping = /^\s*(?:-\s+)?\{(.*)\}\s*$/.exec(line);
      const entries = mapping && !/[[\]{}]/.test(mapping[1]) ? flowEntries(mapping[1]) : null;
      if (!entries) {
        for (let i = 0; i < keys.length; i += 1) refs.push(null);
        continue;
      }
      for (const entry of entries) {
        if (!entry.trim()) continue;
        const kv = /^\s*(['"]?)([A-Za-z0-9_-]+)\1\s*:(?:\s+(.*?))?\s*$/.exec(entry);
        if (!kv) {
          if (/uses/.test(entry)) refs.push(null);
          continue;
        }
        if (kv[2] !== 'uses') continue;
        const value = /^(['"]?)([^'"\s]+)\1$/.exec(kv[3] ?? '');
        refs.push(value ? value[2] : null);
      }
      continue;
    }
    const found = [...line.matchAll(/(?:^|[\s{,[])['"]?uses['"]?\s*:\s*(['"]?)([^'"\s,{}[\]]+)\1\s*$/g)].map((m) => m[2]);
    refs.push(...found);
    for (let i = found.length; i < keys.length; i += 1) refs.push(null);
  }
  return refs;
}

/**
 * The problems of one reference that is not local (`./`): a docker:// image must be pinned to a sha256 digest; any
 * other action or reusable workflow must be GitHub's own or match `patterns`, and an action (not a reusable workflow)
 * must be pinned to a full 40-hex commit SHA.
 */
export function refProblems(ref, patterns) {
  if (ref.startsWith('docker://')) return /@sha256:[0-9a-f]{64}$/.test(ref) ? [] : ['not pinned to a sha256 digest'];
  const problems = [];
  const reusable = ref.includes('/.github/workflows/');
  if (!/^(actions|github)\//.test(ref) && !patterns.some((p) => patternMatches(p, ref))) problems.push('not in allowedActionPatterns');
  if (!reusable && !/@[0-9a-f]{40}$/.test(ref)) problems.push('not pinned to a full commit SHA');
  return problems;
}

/**
 * Every `uses` of the workflow files (`*.yml`, `*.yaml`) of `dir` (a repository's `.github/workflows`), and of every
 * local action (`./path`, its `action.yml` or `action.yaml`) they use, recursively, judged against the configuration:
 * GitHub's own actions (actions/, github/) are allowed by github_owned_allowed; any other action or reusable workflow
 * must match allowedActionPatterns; every action (not a reusable workflow) must be pinned to a full 40-hex commit SHA,
 * as sha_pinning_required demands; a docker:// image to a sha256 digest. A local reusable workflow is one of the files
 * of `dir` itself. A `uses` that cannot be read, or a local action without its file, is a problem. Returns
 * [{ file, ref, problems: [...] }].
 */
export function workflowFindings(dir, cfg) {
  const patterns = cfg.allowedActionPatterns ?? [];
  const root = resolve(dir, '..', '..');
  const found = [];
  const seen = new Set();
  const judge = (file, text) => {
    for (const ref of usesOf(text)) {
      const problems = [];
      if (ref === null) problems.push('a uses that this check cannot read');
      else if (ref.startsWith('./')) {
        if (/^\.\/\.github\/workflows\/[^/]+\.ya?ml$/.test(ref)) continue;
        const actionDir = resolve(root, ref);
        if (!actionDir.startsWith(`${root}/`)) problems.push('outside the repository');
        else {
          const actionFile = ['action.yml', 'action.yaml'].map((f) => join(actionDir, f)).find((f) => existsSync(f));
          if (!actionFile) problems.push('local action without action.yml');
          else if (!seen.has(actionFile)) {
            seen.add(actionFile);
            judge(relative(root, actionFile), readFileSync(actionFile, 'utf8'));
          }
        }
      } else problems.push(...refProblems(ref, patterns));
      found.push({ file, ref: ref ?? '(unreadable)', problems });
    }
  };
  for (const file of readdirSync(dir).filter((f) => /\.ya?ml$/.test(f)).sort()) judge(file, readFileSync(join(dir, file), 'utf8'));
  return found;
}

// --- the organization overview (read only) -------------------------------------------------------------------------
//
// --overview <organization> reads every repository of one organization and shows, per repository, whether it meets
// the target of this script, without a configuration and without any write. It is visibility, not enforcement: the
// exit code is 0 whenever the overview completed, whatever it shows. It sends only GET (apiClient() refuses anything
// else without the write guard, and the overview never calls guarded()).

/** The columns of the overview table: a key (the JSON) and a title (the text table). */
export const OVERVIEW_COLUMNS = Object.freeze([
  Object.freeze({ key: 'defaultBranch', title: 'default branch' }),
  Object.freeze({ key: 'requiredCheck', title: 'required check' }),
  Object.freeze({ key: 'releaseTags', title: 'release tags' }),
  Object.freeze({ key: 'workflowToken', title: 'workflow token' }),
  Object.freeze({ key: 'actionsPolicy', title: 'Actions policy' }),
  Object.freeze({ key: 'forkPullRequests', title: 'fork pull requests' }),
  Object.freeze({ key: 'secretScanning', title: 'secret scanning' }),
  Object.freeze({ key: 'baselineCaller', title: 'baseline caller' }),
  Object.freeze({ key: 'pinnedActions', title: 'pinned actions' }),
]);
export const OVERVIEW_STATUSES = Object.freeze(['ok', 'differs', 'manual', 'unreadable', 'n/a']);
export const DEFAULT_REQUIRED_CHECK = 'baseline / gate';
export const DEFAULT_CHECK_APP = 'github-actions';
export const BASELINE_REPOSITORY = 'expertni-sluzby/security-baseline';
/** A release-style tag: without --config, a tag ruleset must cover it to protect the release tags. */
export const RELEASE_TAG = 'refs/tags/v1.2.3';
/** The overview stops, without retrying, before a request when fewer requests than this are left of the rate limit. */
export const RATE_LIMIT_RESERVE = 50;
const MAX_PAGES = 100;
const MAX_WORKFLOW_FILES = 100;
const MAX_TAG_RULESETS = 20;
const ORG_LOGIN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const CHECK_NAME = /^[A-Za-z0-9 ._/-]{1,100}$/;

/** GitHub's rate limit is (nearly) used up: the overview stops and prints what it has read. */
class RateLimited extends Stop {}

/** One cell: a status of OVERVIEW_STATUSES and the current value as one line of text. */
const cell = (status, current, note) => ({ status, current: String(current).replace(/[|\r\n]+/g, '/').slice(0, 500), ...(note ? { note } : {}) });
const unreadableCell = (answer) => cell('unreadable', answer ? reason(answer) : 'not read');

/**
 * GET only, with the rate limit in view: before each request it stops when fewer than RATE_LIMIT_RESERVE requests are
 * left (x-ratelimit-remaining of the last answer), and it stops at the first answer that says the primary or a
 * secondary rate limit is exceeded (403 or 429 with x-ratelimit-remaining 0, a retry-after header, or a message about
 * the rate limit). It never retries
 * (https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api).
 */
function overviewReader(api, token) {
  const limit = { remaining: null, reset: null, requests: 0 };
  const resetText = () => (limit.reset ? new Date(limit.reset * 1000).toISOString() : 'the reset of the limit');
  const get = async (path) => {
    if (limit.remaining !== null && limit.remaining < RATE_LIMIT_RESERVE) {
      throw new RateLimited(`only ${limit.remaining} requests are left of the token's rate limit (the overview keeps ${RATE_LIMIT_RESERVE}); stopped without retrying; run it again after ${resetText()}`);
    }
    const answer = await api('GET', path, { token });
    limit.requests += 1;
    const remainingHeader = answer.headers?.['x-ratelimit-remaining'];
    if (typeof remainingHeader === 'string' && /^[0-9]+$/.test(remainingHeader)) limit.remaining = Number(remainingHeader);
    const resetHeader = answer.headers?.['x-ratelimit-reset'];
    if (typeof resetHeader === 'string' && /^[0-9]+$/.test(resetHeader)) limit.reset = Number(resetHeader);
    const retryAfter = answer.headers?.['retry-after'];
    if ((answer.status === 403 || answer.status === 429)
      && (limit.remaining === 0 || retryAfter !== undefined || /rate limit/i.test(answer.json?.message ?? ''))) {
      throw new RateLimited(`GET ${path.split('?')[0]}: ${reason(answer)}: GitHub's rate limit; stopped without retrying; run it again after ${retryAfter !== undefined ? `${String(retryAfter).slice(0, 20)} s` : resetText()}`);
    }
    return answer;
  };
  return { get, limit };
}

/**
 * Every page of a list (per_page 100). The next page is asked for while the Link header names rel="next" (or, without
 * a Link header, while a page is full); the URL in the header is never followed, only the page number counts up.
 * Returns { answer, items } (items null when a page could not be read; partial: the items of the pages before it) or
 * { answer: null, items, truncated: true }
 * after MAX_PAGES pages: the list is longer than the overview reads, and the caller marks the overview incomplete. A
 * Stop on the way (the rate limit) carries the items read so far as `partial`.
 */
async function getPages(get, path) {
  const items = [];
  for (let page = 1; page <= MAX_PAGES; page += 1) {
    let answer;
    try {
      answer = await get(`${path}${path.includes('?') ? '&' : '?'}per_page=100&page=${page}`);
    } catch (error) {
      if (error instanceof Stop) error.partial = items;
      throw error;
    }
    if (answer.status !== 200 || !Array.isArray(answer.json)) return { answer, items: null, partial: items };
    items.push(...answer.json);
    const link = answer.headers?.link;
    const next = typeof link === 'string' ? /<[^>]*>\s*;\s*rel="next"/.test(link) : answer.json.length >= 100;
    if (!next || !answer.json.length) return { answer, items };
  }
  return { answer: null, items, truncated: true };
}
const TRUNCATED = `more than ${MAX_PAGES} pages of 100, not all read`;

/**
 * What protects the default branch: the active rules that apply to it at any level (GET rules/branches/{branch}: a
 * repository's and the organization's rulesets) and its classic branch protection (or null). A required check is
 * { context, appId }: appId is the App whose check runs alone satisfy it (integration_id of a rule, app_id of classic
 * protection), null when any source may (a commit status that any token with write access can post).
 */
export function branchFacts(rules, classic) {
  const facts = { pullRequest: false, approvals: 0, lastPush: false, staleDismissed: false, codeOwners: false, noForcePush: false, noDeletion: false, checks: [], sources: [] };
  const approvals = (n) => {
    if (Number.isSafeInteger(n)) facts.approvals = Math.max(facts.approvals, n);
  };
  const check = (context, appId) => {
    if (typeof context !== 'string') return;
    const id = Number.isSafeInteger(appId) ? appId : null;
    if (!facts.checks.some((c) => c.context === context && c.appId === id)) facts.checks.push({ context, appId: id });
  };
  if (Array.isArray(rules) && rules.length) {
    facts.sources.push('ruleset');
    for (const rule of rules) {
      const p = rule?.parameters ?? {};
      if (rule?.type === 'pull_request') {
        facts.pullRequest = true;
        approvals(p.required_approving_review_count);
        if (p.require_last_push_approval === true) facts.lastPush = true;
        if (p.dismiss_stale_reviews_on_push === true) facts.staleDismissed = true;
        if (p.require_code_owner_review === true) facts.codeOwners = true;
      } else if (rule?.type === 'non_fast_forward') facts.noForcePush = true;
      else if (rule?.type === 'deletion') facts.noDeletion = true;
      else if (rule?.type === 'required_status_checks') for (const c of p.required_status_checks ?? []) check(c?.context, c?.integration_id);
    }
  }
  if (isObject(classic)) {
    facts.sources.push('classic protection');
    const reviews = classic.required_pull_request_reviews;
    if (isObject(reviews)) {
      facts.pullRequest = true;
      approvals(reviews.required_approving_review_count);
      if (reviews.require_last_push_approval === true) facts.lastPush = true;
      if (reviews.dismiss_stale_reviews === true) facts.staleDismissed = true;
      if (reviews.require_code_owner_reviews === true) facts.codeOwners = true;
    }
    if (classic.allow_force_pushes?.enabled === false) facts.noForcePush = true;
    if (classic.allow_deletions?.enabled === false) facts.noDeletion = true;
    const rsc = classic.required_status_checks;
    // checks carries the App of each context; contexts (the older field) names the same checks without it.
    if (Array.isArray(rsc?.checks)) for (const c of rsc.checks) check(c?.context, c?.app_id);
    for (const c of rsc?.contexts ?? []) if (!facts.checks.some((x) => x.context === c)) check(c, null);
  }
  return facts;
}

const BRANCH_KINDS = ['protection', 'review', 'minimal'];

/**
 * The default branch against its target. `kinds`: the ruleset kinds the configuration gives a managed repository
 * (null: not managed). Not managed: a pull request with at least 1 approval, no force push, no deletion (the review
 * settings that the review ruleset of --check adds, last push approval, stale approvals dismissed and code owner
 * review, are not judged). Managed: as its configured kinds, the review settings included when it has review;
 * protection alone needs a pull request without approval, minimal only no force push and no deletion.
 */
export function defaultBranchCell(facts, kinds = null, problem = null) {
  if (kinds && !kinds.some((k) => BRANCH_KINDS.includes(k))) return cell('n/a', 'no ruleset of the default branch in the configuration');
  const need = [];
  if (!kinds || kinds.includes('protection') || kinds.includes('review')) need.push(['pull request required', facts.pullRequest]);
  if (!kinds || kinds.includes('review')) need.push(['at least 1 approval', facts.approvals >= 1]);
  if (kinds?.includes('review')) need.push(['last push approved by another', facts.lastPush], ['stale approvals dismissed', facts.staleDismissed], ['code owner review', facts.codeOwners]);
  need.push(['force push blocked', facts.noForcePush], ['deletion blocked', facts.noDeletion]);
  const missing = need.filter(([, ok]) => !ok).map(([what]) => what);
  const found = facts.sources.length
    ? `${facts.pullRequest ? `pull request required, ${facts.approvals} approval(s)` : 'no pull request required'}, force push ${facts.noForcePush ? 'blocked' : 'allowed'}, deletion ${facts.noDeletion ? 'blocked' : 'allowed'} (${facts.sources.join(' + ')})`
    : 'no protection found';
  const text = missing.length ? `${found}; missing: ${missing.join(', ')}` : found;
  if (!missing.length) return cell('ok', text);
  return problem ? cell('unreadable', `${text}; ${problem}`) : cell('differs', text);
}

/**
 * The required check as --check requires it: the entry that hardenedRule() puts into the protection ruleset,
 * { context, integration_id } with the id of the App requiredCheck.appSlug, so that only a check run of that App
 * satisfies it. null when the App could not be resolved.
 */
export function requiredCheckTarget(context, appId) {
  if (!Number.isSafeInteger(appId)) return null;
  return hardenedRule('required_status_checks', null, { requiredCheck: { context } }, appId, 'protection').parameters.required_status_checks.at(-1);
}

/**
 * The required check among the checks the default branch requires: ok only when it is required from the App of the
 * target (a context that any source may satisfy differs). n/a for a managed repository without a protection ruleset.
 */
export function requiredCheckCell(facts, target, { kinds = null, problem = null, appProblem = null, context = target?.context } = {}) {
  if (kinds && !kinds.includes('protection')) return cell('n/a', 'no protection ruleset in the configuration');
  const text = facts.checks.length ? `required: ${facts.checks.map((c) => `${c.context} (${c.appId === null ? 'any source' : `app ${c.appId}`})`).join(', ')}` : 'no required check';
  if (!target) return cell('unreadable', `${text}; the App of the required check: ${appProblem ?? 'not resolved'}`);
  if (facts.checks.some((c) => sameJson({ context: c.context, integration_id: c.appId }, target))) return cell('ok', text);
  const loose = facts.checks.some((c) => c.context === context) ? `; "${context}" is not required from app ${target.integration_id}` : '';
  return problem ? cell('unreadable', `${text}${loose}; ${problem}`) : cell('differs', `${text}${loose}`);
}

/**
 * Release tags: an active tag ruleset as --check sets the ruleset tags: deletion, non_fast_forward and update
 * (without fetch and merge); on the release tags (`patterns` of the configuration for a managed repository, else an
 * include that covers RELEASE_TAG: ~ALL, refs/tags/v*, v*, refs/tags/*, ...); no excluded ref (rulesetBody() drops exclusions); no bypass (a ruleset whose bypass_actors
 * GitHub did not return cannot be judged). `patterns` null: not managed; false: managed without a tags ruleset (n/a).
 */
export function releaseTagsCell(rulesets, patterns = null, problem = null) {
  if (patterns === false) return cell('n/a', 'no tags ruleset in the configuration');
  let ok = false;
  let unknownBypass = false;
  const parts = rulesets.map((r) => {
    const rules = Array.isArray(r?.rules) ? r.rules : [];
    const include = Array.isArray(r?.conditions?.ref_name?.include) ? r.conditions.ref_name.include : [];
    const exclude = Array.isArray(r?.conditions?.ref_name?.exclude) ? r.conditions.ref_name.exclude : [];
    const lacks = ['deletion', 'non_fast_forward', 'update'].filter((t) => !rules.some((x) => x?.type === t)).map((t) => `no ${t} rule`);
    if (rules.some((x) => x?.type === 'update' && x.parameters?.update_allows_fetch_and_merge === true)) lacks.push('update allows fetch and merge');
    if (patterns) {
      const absent = patterns.filter((p) => !include.includes(p));
      if (absent.length) lacks.push(`does not include ${absent.join(', ')}`);
    } else if (!include.length) lacks.push('includes no tag');
    else if (!include.some((p) => p === '~ALL' || patternMatches(p, RELEASE_TAG) || patternMatches(p, RELEASE_TAG.slice('refs/tags/'.length)))) lacks.push(`does not cover release tags (${RELEASE_TAG})`);
    if (exclude.length) lacks.push(`excludes ${exclude.join(', ')}`);
    let bypassUnknown = false;
    if (!Array.isArray(r?.bypass_actors)) {
      bypassUnknown = true;
      lacks.push('bypass actors not returned');
    } else if (r.bypass_actors.length) lacks.push(`bypass ${r.bypass_actors.map((a) => `${a?.actor_type} (${a?.bypass_mode})`).join(', ')}`);
    if (!lacks.length) ok = true;
    else if (bypassUnknown && lacks.length === 1) unknownBypass = true;
    return `${r?.name ?? 'unnamed'} on ${include.join(', ') || 'no tag'}${lacks.length ? `: ${lacks.join(', ')}` : ''}`;
  });
  const text = parts.join('; ') || 'no active tag ruleset';
  if (ok) return cell('ok', text);
  if (problem || unknownBypass) return cell('unreadable', problem ? `${text}; ${problem}` : text);
  return cell('differs', text);
}

/**
 * The workflow files of a repository ({ path, text }, read from its default branch) and the ones that could not be
 * read (text): whether one of them calls the baseline (a `uses` of BASELINE_REPOSITORY), and how many `uses` the
 * offline check (refProblems(), usesOf()) finds not pinned. As --check-workflows, an action must be pinned to a full
 * commit SHA and an image to a sha256 digest; a reusable workflow is not judged for pinning (its ref is shown), and
 * local actions (`./`) are not followed: their files would need more requests.
 */
export function workflowCells(files, unreadable = []) {
  const callers = [];
  const unpinned = [];
  const reusable = [];
  let total = 0;
  let unreadableUses = 0;
  let local = 0;
  for (const f of files) {
    for (const ref of usesOf(f.text)) {
      total += 1;
      if (ref === null) unreadableUses += 1;
      else if (ref.startsWith('./')) local += 1;
      else {
        if (ref.toLowerCase().startsWith(`${BASELINE_REPOSITORY}/`)) callers.push(`${f.path}: ${ref}`);
        if (refProblems(ref, []).some((p) => p.startsWith('not pinned'))) unpinned.push(`${f.path}: ${ref}`);
        else if (ref.includes('/.github/workflows/')) reusable.push(ref);
      }
    }
  }
  const notRead = unreadable.length ? `; not read: ${unreadable.join(', ')}` : '';
  let baselineCaller;
  if (callers.length) baselineCaller = cell('ok', callers.join(', '));
  else if (unreadable.length) baselineCaller = cell('unreadable', `no caller in the files read${notRead}`);
  else baselineCaller = cell('differs', files.length ? `no workflow uses ${BASELINE_REPOSITORY}` : 'no workflow file');
  let pinnedActions;
  const skipped = [...new Set(reusable)];
  const skippedNote = skipped.length ? `${skipped.length} reusable workflow(s) not judged for pinning` : null;
  const notes = `${skipped.length ? `; ${skippedNote}: ${skipped.join(', ')}` : ''}${local ? `; ${local} local action(s) not followed` : ''}`;
  if (!files.length && !unreadable.length) pinnedActions = cell('n/a', 'no workflow file');
  else if (unpinned.length || unreadableUses) {
    const parts = [];
    if (unpinned.length) parts.push(`${unpinned.length} not pinned: ${unpinned.slice(0, 5).join(', ')}${unpinned.length > 5 ? ', ...' : ''}`);
    if (unreadableUses) parts.push(`${unreadableUses} uses this check cannot read`);
    pinnedActions = cell('differs', `${parts.join('; ')}${notes}${notRead}`);
  } else if (unreadable.length) pinnedActions = cell('unreadable', `${total} uses, the actions pinned in the files read${notes}${notRead}`);
  else pinnedActions = cell('ok', `${total} uses, every action pinned${notes}`, skippedNote);
  return { baselineCaller, pinnedActions };
}

/**
 * The target of a repository: the configured ruleset kinds and tag patterns when --config names it with its id
 * (managed), else null (the default target, README).
 */
function overviewTarget(cfg, repo) {
  const match = cfg?.repositories.find((c) => c.name === repo.name && c.id === repo.id);
  if (!match) return { kinds: null, tagPatterns: null };
  return { kinds: kindsOf(match), tagPatterns: match.rulesets?.tags ? [...match.rulesets.tags.patterns] : false };
}

/**
 * The cells of one repository that is not archived; `repo` as GET /orgs/{org}/repos lists it. `ctx`: { get, org,
 * cfg, checkTarget, appProblem, context, truncated } (truncated: the lists this run could not read to the end).
 */
async function readOverviewRepository(ctx, repo) {
  const { get, org } = ctx;
  const cells = {};
  const base = `/repos/${org}/${repo.name}`;
  const target = overviewTarget(ctx.cfg, repo);
  // No default branch in the repository object: nothing to protect and no file to read. Otherwise the requests are
  // sent and only GitHub's own answer makes a column n/a: 404 "Branch not found" for the default branch, 404 "This
  // repository is empty" for the workflow files. The size in the list is not used: GitHub computes it later, and a new
  // repository with content can read 0.
  const noBranch = typeof repo.default_branch !== 'string' || !repo.default_branch;
  let branchMissing = noBranch;
  const cut = (what, limit = TRUNCATED) => {
    ctx.truncated.push(`${repo.name}: ${what} (${limit})`);
    return `${what}: ${limit}`;
  };

  if (noBranch) {
    cells.defaultBranch = cell('n/a', 'no default branch');
    cells.requiredCheck = cell('n/a', 'no default branch');
  } else {
    // The default branch: its active rules at every level and its classic protection (404 "Branch not protected": none).
    const branchPath = repo.default_branch.split('/').map(encodeURIComponent).join('/');
    const rules = await getPages(get, `${base}/rules/branches/${branchPath}`);
    const classic = await get(`${base}/branches/${branchPath}/protection`);
    const notFound = (a) => a?.status === 404 && /branch not found/i.test(a.json?.message ?? '');
    branchMissing = notFound(classic) || (!rules.items && notFound(rules.answer));
    if (branchMissing) {
      cells.defaultBranch = cell('n/a', `the default branch ${repo.default_branch} does not exist (GitHub: Branch not found; an empty repository)`);
      cells.requiredCheck = cell('n/a', cells.defaultBranch.current);
    } else {
      const notProtected = classic.status === 404 && /not protected/i.test(classic.json?.message ?? '');
      const problems = [];
      if (!rules.items) problems.push(`rules: ${reason(rules.answer)}`);
      else if (rules.truncated) problems.push(cut('rules of the default branch'));
      if (classic.status !== 200 && !notProtected) problems.push(`classic protection: ${reason(classic)}`);
      const facts = branchFacts(rules.items ?? [], classic.status === 200 ? classic.json : null);
      const problem = problems.join('; ') || null;
      cells.defaultBranch = defaultBranchCell(facts, target.kinds, problem);
      cells.requiredCheck = requiredCheckCell(facts, ctx.checkTarget, { kinds: target.kinds, problem, appProblem: ctx.appProblem, context: ctx.context });
    }
  }

  // Release tags: the active tag rulesets that apply to the repository, its own and the organization's.
  if (target.tagPatterns === false) cells.releaseTags = releaseTagsCell([], false);
  else {
    const list = await getPages(get, `${base}/rulesets?includes_parents=true&targets=tag`);
    if (!list.items) cells.releaseTags = unreadableCell(list.answer);
    else {
      const tagSets = list.items.filter((r) => r?.target === 'tag' && r?.enforcement === 'active' && Number.isSafeInteger(r?.id));
      const full = [];
      const problems = [];
      if (list.truncated) problems.push(cut('rulesets of the repository'));
      for (const r of tagSets.slice(0, MAX_TAG_RULESETS)) {
        const one = await get(`${base}/rulesets/${r.id}?includes_parents=true`);
        if (one.status === 200 && isObject(one.json)) full.push(one.json);
        else problems.push(`${r.name}: ${reason(one)}`);
      }
      if (tagSets.length > MAX_TAG_RULESETS) problems.push(cut('tag rulesets', `more than ${MAX_TAG_RULESETS} active tag rulesets (${tagSets.length}), the first ${MAX_TAG_RULESETS} read`));
      cells.releaseTags = releaseTagsCell(full, target.tagPatterns, problems.join('; ') || null);
    }
  }

  // The default GITHUB_TOKEN permissions.
  const wf = await get(`${base}/actions/permissions/workflow`);
  if (wf.status === 200) {
    const now = { default_workflow_permissions: wf.json?.default_workflow_permissions, can_approve_pull_request_reviews: wf.json?.can_approve_pull_request_reviews };
    cells.workflowToken = cell(sameJson(now, WORKFLOW_BODY) ? 'ok' : 'differs', JSON.stringify(now));
  } else cells.workflowToken = unreadableCell(wf);

  // The Actions policy: selected actions, SHA pinning, GitHub's own allowed and no "verified" actions.
  const perms = await get(`${base}/actions/permissions`);
  let actionsOff = false;
  if (perms.status !== 200) cells.actionsPolicy = unreadableCell(perms);
  else if (perms.json?.enabled !== true) {
    actionsOff = true;
    cells.actionsPolicy = cell('n/a', 'Actions are off');
  } else {
    const now = { allowed_actions: perms.json?.allowed_actions, sha_pinning_required: perms.json?.sha_pinning_required };
    if (now.allowed_actions !== 'selected') cells.actionsPolicy = cell('differs', JSON.stringify(now));
    else {
      const sel = await get(`${base}/actions/permissions/selected-actions`);
      if (sel.status !== 200) cells.actionsPolicy = cell(now.sha_pinning_required === true ? 'unreadable' : 'differs', `${JSON.stringify(now)}; selected actions: ${reason(sel)}`);
      else {
        const s = { github_owned_allowed: sel.json?.github_owned_allowed, verified_allowed: sel.json?.verified_allowed };
        const patterns = Array.isArray(sel.json?.patterns_allowed) ? sel.json.patterns_allowed.length : 0;
        const ok = now.sha_pinning_required === true && s.github_owned_allowed === true && s.verified_allowed === false;
        cells.actionsPolicy = cell(ok ? 'ok' : 'differs', `${JSON.stringify({ ...now, ...s })}, ${patterns} pattern(s) allowed`);
      }
    }
  }

  // Workflows of fork pull requests: as the stage actions sets them (a private or internal repository: no runs).
  if (actionsOff) cells.forkPullRequests = cell('n/a', 'Actions are off');
  else {
    const forkTarget = repo.private ? FORK_PRIVATE_BODY : FORK_PUBLIC_BODY;
    const fork = await get(`${base}/actions/permissions/${repo.private ? 'fork-pr-workflows-private-repos' : 'fork-pr-contributor-approval'}`);
    if (fork.status === 200) {
      const now = Object.fromEntries(Object.keys(forkTarget).map((k) => [k, fork.json?.[k]]));
      cells.forkPullRequests = cell(sameJson(now, forkTarget) ? 'ok' : 'differs', JSON.stringify(now));
    } else cells.forkPullRequests = unreadableCell(fork);
  }

  // Secret scanning and push protection: security_and_analysis of the list (only an owner, a security manager or an
  // admin of the repository sees it).
  const sa = repo.security_and_analysis;
  if (!isObject(sa)) cells.secretScanning = cell('unreadable', 'not returned (seen only by an owner, a security manager or an admin of the repository)');
  else {
    const now = { secret_scanning: sa.secret_scanning?.status, secret_scanning_push_protection: sa.secret_scanning_push_protection?.status };
    cells.secretScanning = cell(now.secret_scanning === 'enabled' && now.secret_scanning_push_protection === 'enabled' ? 'ok' : 'differs', JSON.stringify(now));
  }

  // The workflow files on the default branch: a caller of the baseline, and the pinning of every uses.
  if (branchMissing) {
    cells.baselineCaller = cell('n/a', 'no default branch to read files from');
    cells.pinnedActions = cell('n/a', 'no default branch to read files from');
    return cells;
  }
  const dir = await get(`${base}/contents/.github/workflows`);
  if (dir.status === 404 && /repository is empty/i.test(dir.json?.message ?? '')) {
    cells.baselineCaller = cell('n/a', 'empty repository (GitHub: This repository is empty)');
    cells.pinnedActions = cell('n/a', 'empty repository (GitHub: This repository is empty)');
  } else if (dir.status === 404) Object.assign(cells, workflowCells([], []));
  else if (dir.status !== 200 || !Array.isArray(dir.json)) {
    cells.baselineCaller = unreadableCell(dir);
    cells.pinnedActions = unreadableCell(dir);
  } else {
    const names = dir.json.filter((e) => e?.type === 'file' && typeof e.name === 'string' && /\.ya?ml$/.test(e.name)).map((e) => e.name).sort();
    const files = [];
    const unreadable = [];
    for (const name of names.slice(0, MAX_WORKFLOW_FILES)) {
      const f = await get(`${base}/contents/.github/workflows/${encodeURIComponent(name)}`);
      if (f.status === 200 && f.json?.encoding === 'base64' && typeof f.json.content === 'string') {
        files.push({ path: name, text: Buffer.from(f.json.content.replace(/\s/g, ''), 'base64').toString('utf8') });
      } else unreadable.push(`${name} (${reason(f)})`);
    }
    if (names.length > MAX_WORKFLOW_FILES) unreadable.push(cut('workflow files', `more than ${MAX_WORKFLOW_FILES} workflow files (${names.length}), the first ${MAX_WORKFLOW_FILES} read`));
    Object.assign(cells, workflowCells(files, unreadable));
  }
  return cells;
}

/**
 * The rows of the organization, in the shape of --check's table, appended to `rows` as they are read (an early stop
 * keeps the rows read before it); `orgJson` as GET /orgs/{org} answered it.
 */
async function readOverviewOrganization(get, org, orgJson, rows, truncated) {
  const row = (setting, current, target, status) => rows.push({ setting, current: String(current).replace(/[|\r\n]+/g, '/'), target, status });
  const show = (value) => (value === undefined ? 'not returned' : JSON.stringify(value));
  const notSet = 'not set by this script';
  row(`org ${org}: plan`, show(orgJson.plan?.name), 'team or enterprise (rulesets and secret scanning of a private repository)', 'info');
  const tfa = orgJson.two_factor_requirement_enabled;
  row(`org ${org}: two-factor authentication required`, typeof tfa === 'boolean' ? show(tfa) : 'not returned (only an owner sees it)', 'true (set by hand: Organization settings > Authentication security; it removes members without 2FA)', tfa === true ? 'ok' : tfa === false ? 'differs' : 'unreadable');
  row(`org ${org}: fine-grained tokens need approval`, 'no REST API', `on (${MANUAL_PAT} > Fine-grained tokens)`, 'manual');
  row(`org ${org}: fine-grained tokens maximum lifetime`, 'no REST API', `set, e.g. 90 days (${MANUAL_PAT} > Fine-grained tokens)`, 'manual');
  row(`org ${org}: classic tokens`, 'no REST API', `restricted (${MANUAL_PAT} > Tokens (classic))`, 'manual');

  const wf = await get(`/orgs/${org}/actions/permissions/workflow`);
  if (wf.status === 200) {
    const now = { default_workflow_permissions: wf.json?.default_workflow_permissions, can_approve_pull_request_reviews: wf.json?.can_approve_pull_request_reviews };
    row(`org ${org}: workflow token permissions`, show(now), `${JSON.stringify(WORKFLOW_BODY)} (stage org; the default of every repository)`, sameJson(now, WORKFLOW_BODY) ? 'ok' : 'differs');
  } else row(`org ${org}: workflow token permissions`, reason(wf), JSON.stringify(WORKFLOW_BODY), 'unreadable');

  const actionsTarget = `{"allowed_actions":"selected","sha_pinning_required":true}, GitHub's own allowed, no verified actions (${notSet}; it binds every repository)`;
  const perms = await get(`/orgs/${org}/actions/permissions`);
  if (perms.status === 200) {
    const now = { enabled_repositories: perms.json?.enabled_repositories, allowed_actions: perms.json?.allowed_actions, sha_pinning_required: perms.json?.sha_pinning_required };
    if (now.allowed_actions !== 'selected') row(`org ${org}: Actions policy`, show(now), actionsTarget, 'differs');
    else {
      const sel = await get(`/orgs/${org}/actions/permissions/selected-actions`);
      if (sel.status === 200) {
        const s = { github_owned_allowed: sel.json?.github_owned_allowed, verified_allowed: sel.json?.verified_allowed, patterns_allowed: sel.json?.patterns_allowed };
        const ok = now.sha_pinning_required === true && s.github_owned_allowed === true && s.verified_allowed === false;
        row(`org ${org}: Actions policy`, show({ ...now, ...s }), actionsTarget, ok ? 'ok' : 'differs');
      } else row(`org ${org}: Actions policy`, `${show(now)}; selected actions: ${reason(sel)}`, actionsTarget, now.sha_pinning_required === true ? 'unreadable' : 'differs');
    }
  } else row(`org ${org}: Actions policy`, reason(perms), actionsTarget, 'unreadable');

  for (const [path, target, what] of [
    ['fork-pr-contributor-approval', FORK_PUBLIC_BODY, 'workflows of fork pull requests (public repositories)'],
    ['fork-pr-workflows-private-repos', FORK_PRIVATE_BODY, 'workflows of fork pull requests (private repositories)'],
  ]) {
    const answer = await get(`/orgs/${org}/actions/permissions/${path}`);
    if (answer.status === 200) {
      const now = Object.fromEntries(Object.keys(target).map((k) => [k, answer.json?.[k]]));
      row(`org ${org}: ${what}`, show(now), `${JSON.stringify(target)} (${notSet})`, sameJson(now, target) ? 'ok' : 'differs');
    } else row(`org ${org}: ${what}`, reason(answer), `${JSON.stringify(target)} (${notSet})`, 'unreadable');
  }

  const rulesets = await getPages(get, `/orgs/${org}/rulesets`);
  if (rulesets.items) {
    const names = rulesets.items.map((r) => `${r?.name ?? 'unnamed'} (${r?.target ?? 'no target'}, ${r?.enforcement ?? 'no enforcement'})`);
    if (rulesets.truncated) truncated.push(`the rulesets of the organization (${TRUNCATED})`);
    row(`org ${org}: rulesets of the organization`, `${names.length ? names.join(', ') : 'none'}${rulesets.truncated ? `; ${TRUNCATED}` : ''}`, 'shown only; their active rules count in the repository columns', rulesets.truncated ? 'unreadable' : 'info');
  } else row(`org ${org}: rulesets of the organization`, reason(rulesets.answer), 'shown only', 'unreadable');
}

/** How many repositories (read, not archived) have each status, per column. */
export function overviewSummary(repositories) {
  const read = repositories.filter((r) => !r.archived && r.cells);
  return Object.fromEntries(OVERVIEW_COLUMNS.map(({ key }) => [key, Object.fromEntries(OVERVIEW_STATUSES.map((s) => [s, read.filter((r) => r.cells[key]?.status === s).length]))]));
}

/** The text of the overview: the organization block, the table, the cells that are not ok, the summary, a closing line. */
export function overviewLines(report) {
  const lines = [];
  const repos = report.repositories;
  const archived = repos.filter((r) => r.archived).length;
  const read = repos.filter((r) => !r.archived && r.cells).length;
  const notRead = repos.filter((r) => !r.archived && !r.cells);
  const listed = `${repos.length}${report.listComplete ? '' : ' (the list is incomplete)'}`;
  lines.push(`organization ${report.organization.login} (id ${report.organization.id}): ${listed} repositories, ${archived} archived (not read); required check "${report.requiredCheck}" of app ${report.requiredCheckApp ?? 'not resolved'}${report.managedFrom ? `; managed: the repositories of ${report.managedFrom}` : ''}`);
  lines.push('this report lists weaknesses of the repositories, private ones included: do not publish it');
  lines.push(table(report.organizationSettings));
  lines.push('');
  lines.push(['repository', 'visibility', 'managed', ...OVERVIEW_COLUMNS.map((c) => c.title)].join(' | '));
  for (const r of repos) {
    const managed = r.managed ?? '-';
    const statuses = OVERVIEW_COLUMNS.map(({ key }) => (r.archived ? 'n/a' : r.cells ? r.cells[key].status : 'not read'));
    lines.push([r.name, `${r.visibility}${r.archived ? ', archived' : ''}`, managed, ...statuses].join(' | '));
  }
  lines.push('');
  lines.push('cells that are not ok, and ok cells with a note (repository | column | status | current):');
  for (const r of repos.filter((x) => !x.archived && x.cells)) {
    for (const { key, title } of OVERVIEW_COLUMNS) if (r.cells[key].status !== 'ok' || r.cells[key].note) lines.push(`${r.name} | ${title} | ${r.cells[key].status} | ${r.cells[key].current}`);
  }
  for (const r of notRead) lines.push(`${r.name} | all | not read | ${r.notRead}`);
  lines.push('');
  lines.push(`summary (${read} repositories read):`);
  for (const { key, title } of OVERVIEW_COLUMNS) {
    const counts = report.summary[key];
    lines.push(`${title}: ${counts.ok} of ${read} ok; ${OVERVIEW_STATUSES.filter((s) => s !== 'ok').map((s) => `${s} ${counts[s]}`).join(', ')}`);
  }
  lines.push(report.complete
    ? `OVERVIEW COMPLETE: ${read} repositories read, nothing changed; it shows the state and enforces nothing (exit 0)`
    : `OVERVIEW INCOMPLETE: ${report.stopped}; ${read} of ${repos.length - archived} listed repositories read${report.listComplete ? '' : ', the list of repositories is incomplete'}, nothing changed`);
  return lines;
}

/** --overview <organization>: reads, prints, optionally writes the JSON; exit 0 when complete, 1 when it stopped. */
async function overview(args) {
  const org = args.organization;
  let cfg = null;
  if (args.config !== null) {
    cfg = loadConfig(args.config);
    if (!sameText(cfg.organization.login, org)) fail(`${args.config} is the configuration of ${cfg.organization.login}, not of ${org}; refused`);
  }
  const context = args.requiredCheck ?? cfg?.requiredCheck.context ?? DEFAULT_REQUIRED_CHECK;
  const appSlug = cfg?.requiredCheck.appSlug ?? DEFAULT_CHECK_APP;
  const api = apiClient(endpoint());
  const token = await personToken();
  const { get, limit } = overviewReader(api, token);

  const me = await get('/user');
  if (me.status !== 200 || typeof me.json?.login !== 'string' || !NAME.test(me.json.login)) throw new Stop(`the signed-in account: ${reason(me)}`);
  const scopesHeader = me.headers['x-oauth-scopes'];
  const scopes = typeof scopesHeader === 'string' ? scopesHeader.split(',').map((s) => s.trim()).filter(Boolean) : null;
  say(`signed in to GitHub as ${me.json.login}; scopes of the token: ${scopes ? scopes.join(', ') || 'none' : 'not stated'}; the overview only reads`);
  const missing = scopes ? ['repo', 'admin:org'].filter((s) => !scopes.includes(s)) : [];
  if (missing.length) say(`the token lacks ${missing.join(', ')}: the cells that need it are unreadable (README, Organization overview)`);
  const membership = await get(`/user/memberships/orgs/${org}`);
  if (membership.status !== 200 || membership.json?.role !== 'admin' || membership.json?.state !== 'active') {
    say(`${me.json.login} is not an active owner of ${org} (${membership.status === 200 ? `${membership.json?.role ?? 'no role'}, ${membership.json?.state ?? 'no state'}` : reason(membership)}): many cells will be unreadable`);
  }
  const orgAnswer = await get(`/orgs/${org}`);
  if (orgAnswer.status !== 200 || !Number.isSafeInteger(orgAnswer.json?.id) || !sameText(orgAnswer.json?.login, org)) throw new Stop(`the organization ${org}: ${orgAnswer.status === 200 ? 'another login or no id' : reason(orgAnswer)}`);
  if (cfg && orgAnswer.json.id !== cfg.organization.id) throw new Stop(`the organization ${org} answers id ${orgAnswer.json.id}, not ${cfg.organization.id} of ${args.config}; refused`);

  const report = {
    tool: 'github-hardening --overview',
    readAt: new Date().toISOString(),
    organization: { login: org, id: orgAnswer.json.id },
    requiredCheck: context,
    requiredCheckApp: null,
    baselineRepository: BASELINE_REPOSITORY,
    managedFrom: cfg ? args.config : null,
    complete: false,
    stopped: null,
    listComplete: false,
    truncated: [],
    columns: OVERVIEW_COLUMNS.map((c) => ({ ...c })),
    organizationSettings: [],
    repositories: [],
    summary: null,
  };
  const ctx = { get, org, cfg, context, checkTarget: null, appProblem: null, truncated: report.truncated };
  try {
    // The App of the required check, as --check resolves it: only its check runs satisfy the check.
    const app = await get(`/apps/${appSlug}`);
    if (app.status === 200 && Number.isSafeInteger(app.json?.id) && app.json?.slug === appSlug) {
      report.requiredCheckApp = `${appSlug} (${app.json.id})`;
      ctx.checkTarget = requiredCheckTarget(context, app.json.id);
    } else ctx.appProblem = `${appSlug}: ${app.status === 200 ? 'no id or another slug' : reason(app)}`;

    await readOverviewOrganization(get, org, orgAnswer.json, report.organizationSettings, report.truncated);
    const addRepos = (items) => {
      const seen = new Set();
      const repos = items.filter((r) => typeof r?.name === 'string' && !seen.has(r.name) && seen.add(r.name)).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      for (const r of repos) {
        const match = cfg?.repositories.find((c) => c.name === r.name);
        report.repositories.push({
          name: r.name,
          visibility: typeof r.visibility === 'string' ? r.visibility : r.private ? 'private' : 'public',
          archived: r.archived === true,
          managed: cfg ? (match ? (match.id === r.id ? 'yes' : 'id differs') : 'no') : null,
          cells: null,
          notRead: r.archived === true ? 'archived' : 'not read yet',
        });
      }
      return repos;
    };
    let list;
    try {
      list = await getPages(get, `/orgs/${org}/repos?type=all&sort=full_name`);
    } catch (error) {
      // Stopped inside the list: the repositories listed so far are rows "not read", and the list is incomplete.
      if (error instanceof Stop && Array.isArray(error.partial)) {
        addRepos(error.partial);
        throw new (error instanceof RateLimited ? RateLimited : Stop)(`${error.message}; the list of repositories stopped after ${error.partial.length}`);
      }
      throw error;
    }
    if (!list.items) {
      // A page after the first failed: the repositories of the pages before it are rows "not read".
      addRepos(list.partial ?? []);
      throw new Stop(`the repositories of ${org}: ${reason(list.answer)}; the list of repositories stopped after ${(list.partial ?? []).length}`);
    }
    if (list.truncated) report.truncated.push(`the list of repositories (${TRUNCATED}; ${list.items.length} read)`);
    else report.listComplete = true;
    const repos = addRepos(list.items);
    let done = 0;
    for (const [i, r] of repos.entries()) {
      const entry = report.repositories[i];
      if (entry.archived) continue;
      entry.cells = NAME.test(r.name)
        ? await readOverviewRepository(ctx, r)
        : Object.fromEntries(OVERVIEW_COLUMNS.map(({ key }) => [key, cell('unreadable', 'a repository name this script does not read')]));
      entry.notRead = null;
      done += 1;
      if (done % 25 === 0) say(`read ${done} repositories (${limit.requests} requests; rate limit remaining ${limit.remaining ?? 'not stated'})`);
    }
    // A list that was longer than the overview reads is an early stop too: not every setting was seen.
    if (report.truncated.length) report.stopped = `lists longer than the overview reads: ${report.truncated.join('; ')}`;
    else report.complete = true;
  } catch (error) {
    if (!(error instanceof Stop)) throw error;
    report.stopped = error.message;
    for (const r of report.repositories) if (!r.archived && !r.cells) r.notRead = `not read: the overview stopped (${error instanceof RateLimited ? 'rate limit' : 'error'})`;
  }
  report.summary = overviewSummary(report.repositories);
  for (const line of overviewLines(report)) out(line);
  if (args.json) {
    try {
      // Owner-only: the report lists weaknesses of private repositories.
      writeFileSync(args.json, `${scrub(JSON.stringify(report, null, 2))}\n`, { mode: 0o600 });
      chmodSync(args.json, 0o600);
      say(`wrote ${args.json} (mode 0600; do not publish it)`);
    } catch (error) {
      fail(`cannot write ${args.json}: ${error.message}`);
    }
  }
  if (!report.complete) say(`stopped: ${report.stopped}`);
  process.exitCode = report.complete ? 0 : 1;
}

// --- output --------------------------------------------------------------------------------------------------------

export function table(rows) {
  const lines = ['setting | current | target | status'];
  for (const r of rows) lines.push(`${r.setting} | ${r.current} | ${r.target} | ${r.status}`);
  return lines.join('\n');
}

/** One line from standard input (the confirmation); null at its end. */
function readLine() {
  return new Promise((resolve) => {
    let text = '';
    const done = (value) => {
      process.stdin.off('data', onData);
      process.stdin.off('end', onEnd);
      process.stdin.pause();
      resolve(value);
    };
    const onData = (chunk) => {
      text += chunk;
      const at = text.indexOf('\n');
      if (at >= 0) done(text.slice(0, at).replace(/\r$/, ''));
      else if (text.length > 1000) done(null);
    };
    const onEnd = () => done(text ? text : null);
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', onData);
    process.stdin.on('end', onEnd);
    process.stdin.resume();
  });
}

// --- main ----------------------------------------------------------------------------------------------------------

/** The arguments: --config <file> exactly once, and one mode (--check, --check-workflows <dir>, or --only ...). */
export function parseArgs(argv) {
  const args = [];
  let config = null;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--config') {
      if (config !== null || typeof argv[i + 1] !== 'string' || !argv[i + 1] || argv[i + 1].startsWith('--')) return { error: USAGE };
      config = argv[(i += 1)];
    } else args.push(argv[i]);
  }
  if (args.includes('--overview')) return parseOverviewArgs(args, config);
  if (config === null) return { error: `${USAGE}\n--config names the configuration file; there is no default` };
  if (args.length === 1 && args[0] === '--check') return { mode: 'check', yes: false, stages: new Set(), config };
  if (args.length === 2 && args[0] === '--check-workflows' && args[1] && !args[1].startsWith('--')) return { mode: 'workflows', yes: false, stages: new Set(), config, workflows: args[1] };
  const stages = new Set();
  let yes = false;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--yes' && !yes) yes = true;
    else if (args[i] === '--only' && STAGES.includes(args[i + 1]) && !stages.has(args[i + 1])) stages.add(args[(i += 1)]);
    else return { error: USAGE };
  }
  if (!stages.size) return { error: `${USAGE}\nan applying run names its stages with --only; the order is in ${README}` };
  if (stages.has('rulesets') && stages.has('actions')) return { error: `refused: --only rulesets never runs together with --only actions; first actions, then a passing run of the required check, then rulesets (${README})` };
  return { mode: 'apply', yes, stages, config };
}

/**
 * The arguments of --overview <organization>: each of --json <file> and --required-check <context> at most once;
 * --config (optional, parsed by parseArgs()) marks the repositories it names as managed.
 */
function parseOverviewArgs(args, config) {
  const flags = { '--overview': 'organization', '--json': 'json', '--required-check': 'requiredCheck' };
  const found = {};
  for (let i = 0; i < args.length; i += 2) {
    const key = flags[args[i]];
    const value = args[i + 1];
    if (!key || key in found || typeof value !== 'string' || !value || value.startsWith('--')) return { error: USAGE };
    found[key] = value;
  }
  if (!ORG_LOGIN.test(found.organization)) return { error: `${USAGE}\n--overview takes the login of an organization` };
  if (found.requiredCheck !== undefined && !CHECK_NAME.test(found.requiredCheck)) return { error: `${USAGE}\n--required-check takes a check name` };
  return { mode: 'overview', organization: found.organization, config, json: found.json ?? null, requiredCheck: found.requiredCheck ?? null };
}

async function main() {
  process.exitCode = 1;
  const args = parseArgs(process.argv.slice(2));
  if (args.error) fail(args.error, 2);
  if (args.mode === 'overview') {
    await overview(args);
    return;
  }
  const cfg = loadConfig(args.config);

  if (args.mode === 'workflows') {
    if (!cfg.allowedActionPatterns) fail('the configuration has no allowedActionPatterns to check the workflows against');
    let found;
    try {
      found = workflowFindings(args.workflows, cfg);
    } catch (error) {
      fail(`cannot read the workflows in ${args.workflows}: ${error.message}`);
    }
    const bad = found.filter((f) => f.problems.length);
    for (const f of found) out(`${f.file} | ${f.ref} | ${f.problems.length ? f.problems.join('; ') : 'ok'}`);
    out(bad.length ? `NOT ALL ALLOWED: ${bad.length} of ${found.length} references` : `all ${found.length} references allowed and pinned`);
    process.exitCode = bad.length ? 3 : 0;
    return;
  }

  const api = apiClient(endpoint());
  const org = cfg.organization.login;
  const fullName = `${org}/${cfg.repositories[0].name}`;

  const token = await personToken();
  const me = await api('GET', '/user', { token });
  if (me.status !== 200 || typeof me.json?.login !== 'string' || !NAME.test(me.json.login)) throw new Stop(`the signed-in account: ${reason(me)}; refused, nothing changed`);
  const login = me.json.login;
  const scopesHeader = me.headers['x-oauth-scopes'];
  const scopes = typeof scopesHeader === 'string' ? scopesHeader.split(',').map((s) => s.trim()).filter(Boolean) : null;
  say(`signed in to GitHub as ${login}; scopes of the token: ${scopes ? scopes.join(', ') || 'none' : 'not stated'}`);
  const membership = await api('GET', `/user/memberships/orgs/${org}`, { token });
  if (membership.status !== 200) throw new Stop(`the membership of ${login} in ${org}: ${reason(membership)}; refused, nothing changed`);
  if (membership.json?.role !== 'admin' || membership.json?.state !== 'active' || membership.json?.organization?.id !== cfg.organization.id) {
    throw new Stop(`${login} is ${membership.json?.role ?? 'no role'} (${membership.json?.state ?? 'no state'}) in organization id ${membership.json?.organization?.id ?? 'none'}, not an active owner (admin) of ${cfg.organization.id}; refused, nothing changed`);
  }

  const first = await readState(api, token, cfg, login);
  out(table(first.rows));
  if (args.mode === 'check') {
    // A green check would say that every setting is verified. The manual rows (2FA, the token policies, CODEOWNERS)
    // and the unreadable ones are not, so they keep the exit code at 3 as the rows that differ do.
    out(summary(first.rows));
    process.exitCode = first.rows.some((r) => !['ok', 'info'].includes(r.status)) ? 3 : 0;
    return;
  }
  for (const c of first.changes) c.stage = stageOf(c.method, c.path);
  const changes = first.changes.filter((c) => args.stages.has(c.stage));
  const later = first.changes.filter((c) => !args.stages.has(c.stage));
  if (later.length) out(`not in this run (other stages): ${later.map((c) => `${c.setting} [${c.stage}]`).join('; ')}`);
  // A ruleset that cannot be changed without weakening it is a manual row, and an applying run of the stage rulesets
  // that leaves it ends with 1.
  const blocked = args.stages.has('rulesets') ? first.rows.filter((r) => r.conflict) : [];
  for (const r of blocked) say(`not changed: ${r.setting}: ${r.current}`);
  if (!changes.length) {
    out(`nothing to change in stage(s) ${[...args.stages].join(', ')}`);
    process.exitCode = blocked.length ? 1 : 0;
    return;
  }
  out(`changes (${changes.length}) in stage(s) ${[...args.stages].join(', ')}:`);
  for (const c of changes) out(`  ${c.method} ${c.path}  ${c.setting}`);
  if (args.stages.has('org')) out(`the stage org changes the default of every repository of ${org} (row "repositories the stage org affects")`);
  if (scopes) {
    const need = new Set(['repo']);
    for (const c of changes) if (c.needsScope) need.add(c.needsScope);
    const missing = [...need].filter((s) => !scopes.includes(s));
    if (missing.length) throw new Stop(`the token lacks the scope(s) ${missing.join(', ')} (gh auth refresh --scopes ${missing.join(',')}); refused, nothing changed`);
  }
  if (!args.yes) {
    process.stderr.write(`github-hardening: type ${fullName} to apply these ${changes.length} changes: `);
    const typed = await readLine();
    if (typed?.trim() !== fullName) throw new Stop('not confirmed; nothing changed');
  }

  const ids = { mode: 'apply', sent: new Set(), stages: args.stages, ...first.state };
  const failed = new Set();
  for (const change of changes) {
    if (change.after && failed.has(change.after)) {
      say(`skipped: ${change.setting} (waits for ${change.after}, which failed)`);
      failed.add(change.setting);
      continue;
    }
    // A definite refusal by GitHub (4xx/5xx) changed nothing; the run goes on with the next change and fails at the end.
    // A lost answer (Stop from the client) ends the run: what it did is unknown.
    const answer = await guarded(api, ids, cfg, change.method, change.path, change.body, { token });
    if (answer.status >= 200 && answer.status < 300) {
      say(`changed: ${change.setting} (HTTP ${answer.status})`);
      if (change.setsSelected) ids.repos[change.setsSelected].allowedSelected = true;
    } else {
      failed.add(change.setting);
      const hint = answer.status === 403 || answer.status === 422 ? ' (a plan limit or a setting of the organization may prevent it; README)' : answer.status === 409 ? ' (the organization prevents this setting)' : '';
      say(`FAILED: ${change.setting}: ${reason(answer)}${hint}`);
    }
  }

  const after = await readState(api, token, cfg, login);
  out('after the changes:');
  out(table(after.rows));
  out(summary(after.rows));
  const left = after.changes.filter((c) => args.stages.has(stageOf(c.method, c.path)));
  process.exitCode = failed.size || left.length || blocked.length ? 1 : 0;
}

/** The closing line: how many rows differ and how many are manual or unreadable, i.e. not verified. */
export function summary(rows) {
  const count = (status) => rows.filter((r) => r.status === status).length;
  const open = count('manual') + count('unreadable');
  const parts = [`${count('differs')} differ`, `${open} manual or unverifiable`];
  return open || count('differs')
    ? `NOT ALL VERIFIED: ${parts.join(', ')}; a manual row (2FA, token policies, CODEOWNERS) is not checked or set by this script`
    : 'all settings as the target';
}

const invokedDirectly = (() => {
  try {
    return Boolean(process.argv[1]) && pathToFileURL(realpathSync(process.argv[1])).href === import.meta.url;
  } catch {
    return false;
  }
})();

if (invokedDirectly) {
  process.stderr.on('error', () => {});
  main().catch((error) => fail(error instanceof Stop ? error.message : `internal error: ${error?.message ?? String(error)}`));
}
