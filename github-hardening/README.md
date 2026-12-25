# github-hardening — the GitHub settings of an organization and its repositories

`github-hardening.mjs` reads, and on request sets, the GitHub settings that decide whether a stolen token or a pushed
workflow can reach the default branch, the release tags and the secrets of a repository. Node 20 or later, standard
library only, no dependencies. `example.json` is a valid configuration with invented names; `test/` runs the script
against a fake GitHub API on 127.0.0.1.

## Why

In December 2026 an attacker took over the CI of the Adoptium project. The chain, as the public write-up describes it:
long-lived tokens of two bot accounts; workflows pushed to new branches and straight to the deployment branch; release
secrets readable from any branch and printed encoded, so log masking did not hide them; an OIDC trust that accepted a
workflow from an unprotected branch; a bot that merged its own pull request. Each link is a GitHub setting that was
left at its default. This tool sets those settings to a target in which the same chain stops: no direct push and no
unreviewed merge to the default branch, a required check that only GitHub Actions can satisfy, immutable release tags,
read-only workflow tokens that cannot approve pull requests, only allowed actions pinned to a commit SHA, no secrets
for fork pull requests, secret scanning with push protection.

## Who runs it, and how

An **owner of the organization**, with their own GitHub CLI login (`gh auth login`). The script takes the token from
`gh auth token` and keeps it in memory only. The token needs `repo`, and `admin:org` for the stage `org`
(`gh auth refresh --scopes admin:org`); the script refuses before any write when a scope is missing.

Because it runs with an organization owner's token, **run it from a pinned copy that you have read**: copy
`github-hardening.mjs` from a specific commit of this repository into your repository (or check out that commit),
record the commit and the file's sha256, and test that the copy matches. Never fetch it at run time from a moving ref
(`main`, `v1`): whoever can move that ref would run code with your owner token.

    node github-hardening.mjs --config <file> --check
    node github-hardening.mjs --config <file> --only <stage> [--only <stage> ...] [--yes]
    node github-hardening.mjs --config <file> --check-workflows <directory>
    node github-hardening.mjs --overview <organization> [--config <file>] [--required-check <context>] [--json <file>]

`--config` is required for the first three; there is no default file. `--overview` needs none (*Organization
overview* below).

- `--check` only reads. It prints one table, setting | current | target | status, and a closing line. Status: `ok`
  (as the target), `info`, `differs` (the script would set it), `manual` (set by hand, or only read by the script),
  `unreadable` (GitHub answered with an error). Exit 0 only when every row is `ok` or `info`; 3 when a row differs, is
  manual or unreadable; 1 on an error. The token policies have no REST API, so their rows are always `manual` and a
  real organization never exits 0: read the rows.
- `--only <stage>` applies. It prints the table and the changes of the named stages (and the changes of the other
  stages as "not in this run"), and applies them only after you type the full name of the **first repository of the
  configuration** (`<organization>/<repository>`), or with `--yes`. Then it reads again and prints the table. A second
  run of the same stage changes nothing.
- `--check-workflows <directory>` reads only files, sends no request and needs no token: every action and reusable
  workflow outside the repository that the workflow files use must match `allowedActionPatterns` (GitHub's own
  `actions/*` and `github/*` are allowed by the policy itself), every action must be pinned to a full 40-hex commit SHA,
  and a `docker://` image to a `sha256` digest. It reads `uses` in block and flow style (`- {uses: …}`) and follows
  local actions (`uses: ./path`) into their `action.yml` or `action.yaml`, recursively; a `uses` it cannot read, or a
  local action without its file, is a finding. Pass the repository's `.github/workflows`. Exit 0 or 3. Run it (or a test that calls it) in the consumer
  repository, so that a new workflow that the Actions policy would block is found before it is merged.

**Why `--check` is not run in CI.** It needs an organization owner's token, and such a token in CI is exactly the
long-lived, powerful credential the Adoptium chain started from. `--check-workflows` needs no token and belongs in CI.

## Organization overview

`--overview <organization>` shows, for **every** repository of an organization, how far it is from the target of this
tool, without a configuration and **without any write**. It is for the time before the target is enforced: an
organization whose projects would break if the settings were enforced at once can see the state now, and each
project then moves on its own.

**Who runs it.** An owner of the organization, with their own `gh` login, from a pinned copy as above. The token needs
`repo` (private repositories, their settings, rulesets, branch protection and workflow files) and `admin:org` (the
organization's Actions rows); `gh auth refresh --scopes admin:org`. GitHub has no read-only variant of these scopes for
a classic token; the overview itself only reads. With a missing scope, or as a member who is not an owner, the run goes
on and the cells it cannot read are `unreadable`; it says so on standard error.

**The report is sensitive.** It lists the weaknesses of every repository, private ones included: which default branch
has no protection, which tags anyone may move, which workflow runs unpinned code. Do not publish it, do not attach it
to an issue or a pull request, and do not run the overview in CI, where the logs are visible to everyone with read
access (it also needs an owner token, see *Why `--check` is not run in CI*). `--json` writes the file with mode 0600
(owner only); keep it out of any repository.

**It only reads.** Every request is a GET; the request function refuses any other method that has not passed the write
guard, and the overview never calls the guard. The tests run it against a fake GitHub that records every method and
fail on any request that is not a GET.

**How it fits the stages.**

1. `--overview` across the organization: visibility, nothing enforced.
2. Per project: its own configuration and the stages `actions`, `repository`, `rulesets` (*Stages and their order*).
   `--overview <organization> --config <file>` marks the repositories a configuration names as `managed` (`yes`, `no`,
   or `id differs` when the name matches but the id does not) and judges a managed repository against its configured
   rulesets (below).
3. When the projects are migrated: the organization-level settings, `--only org`.

**Output.** On standard output: the organization block (the `--check` rows of the organization and the organization
settings only the overview reads), one table with a row per repository (sorted by name) and a column per item below,
each cell `ok`, `differs`, `manual`, `unreadable` or `n/a`; then one line for every cell that is not `ok` with what was
found; an `ok` cell with a note (reusable workflows not judged) gets such a line too; then a summary per column (how many repositories are `ok`, and the count of every other status) and a closing
line. Archived repositories are rows of `n/a` and get no request. `--json <file>` writes the same data as JSON
(`columns`, `organizationSettings`, `repositories[].cells.<key>.{status,current}`, `summary`, `complete`, `stopped`,
`listComplete`, `truncated`) for a later comparison. No token is printed or written.

**Exit code.** 0 whenever the overview completed, however many cells differ: it is visibility, not enforcement. 1 on
an error, and when it did not see everything: it stopped before the end (an error, the rate limit), or a list was
longer than it reads (more than 100 pages of 100: the repositories of the organization, the rules of a default branch,
the rulesets of a repository or of the organization; more than 20 active tag rulesets or 100 workflow files of one
repository); the message names each such list and its limit. It then still prints, and writes, what it read: the
organization rows read before the stop; every repository listed before it, also when a later page of the list failed
(`not read` when its settings were not read); how many were listed and that the list is incomplete; and why it
stopped. A later `--fail-on <column>` could turn it into a gate; it does not exist.

**The rate limit.** The overview reads `x-ratelimit-remaining` from every answer and stops before a request when fewer
than 50 requests are left, and at the first answer that says the primary or a secondary rate limit is exceeded (403 or
429 with no requests left, a `retry-after` header, or a message about the rate limit). It never retries; the message
says when to run it again. A repository costs about 10 requests plus one per workflow file.

**A 403 or 404 on one repository** is `unreadable` in that cell only; the overview goes on. A column is `n/a` for an
empty repository only when GitHub itself says so: the repository object has no default branch, or the branch protection
answers 404 "Branch not found" (then the workflow columns are `n/a` too), or the workflows path answers 404 "This
repository is empty". The `size` of the list is not used: GitHub computes it later, and a new repository with content
can read 0.

**The target of a repository.** A repository that `--config` names with its id is judged against its configured
rulesets, as `--check` judges it: `review` needs a pull request with at least 1 approval, the last push approved by
someone else, stale approvals dismissed and code owner review; `protection` a pull request (no approval) and the
required check; `minimal` only no force push and no deletion; `tags` its configured `patterns`. A kind it does not
configure is `n/a`. Every other repository is judged against the **default target**: a pull request with at least 1
approval, no force push, no deletion, the required check, and a tag ruleset whose include covers release tags (a
pattern that matches `refs/tags/v1.2.3`: `~ALL`, `refs/tags/v*`, `v*`, `refs/tags/*`; `refs/tags/release-*` alone does
not). The default target does not
judge last push approval, stale review dismissal or code owner review, and it asks for an approval, so a repository
whose own configuration has only `protection` or `minimal` shows `differs` until `--config` names it.

| Column | `ok` when | Endpoint (GET) |
|---|---|---|
| default branch | as *The target of a repository*, by any active ruleset (of the repository or the organization) or by classic branch protection | `/repos/{org}/{repo}/rules/branches/{branch}`, `/repos/{org}/{repo}/branches/{branch}/protection` (404 "Branch not protected": none) |
| required check | the required check (`--required-check`, else `requiredCheck.context` of `--config`, else `baseline / gate`) is required **from the App** `requiredCheck.appSlug` (default `github-actions`), exactly the entry `--check` writes: `integration_id` of a rule, `app_id` of classic protection. A context that any source may satisfy (no App, or another App) is `differs`; when the App cannot be resolved the cell is `unreadable` | same, and `/apps/{app_slug}` |
| release tags | an active tag ruleset holds deletion, non_fast_forward and update (without fetch and merge), includes the configured `patterns` (default target: an include that covers `refs/tags/v1.2.3`), excludes nothing (`--check` drops exclusions) and has no bypass actor; a ruleset whose `bypass_actors` GitHub does not return is `unreadable` | `/repos/{org}/{repo}/rulesets?includes_parents=true&targets=tag`, `.../rulesets/{id}?includes_parents=true` |
| workflow token | `default_workflow_permissions: read`, `can_approve_pull_request_reviews: false` | `/repos/{org}/{repo}/actions/permissions/workflow` |
| Actions policy | `allowed_actions: selected`, `sha_pinning_required: true`, GitHub's own actions allowed, no "verified" actions; `n/a` when Actions are off | `/repos/{org}/{repo}/actions/permissions`, `.../selected-actions` |
| fork pull requests | as the stage `actions` sets them (public: approval for all external contributors; private and internal: fork runs off, no write token, no secrets); `n/a` when Actions are off | `.../fork-pr-contributor-approval` or `.../fork-pr-workflows-private-repos` |
| secret scanning | secret scanning and push protection enabled | `security_and_analysis` of `/orgs/{org}/repos` |
| baseline caller | a workflow file on the default branch has a `uses` of `expertni-sluzby/security-baseline` | `/repos/{org}/{repo}/contents/.github/workflows`, `.../contents/.github/workflows/{file}` |
| pinned actions | every action of those files is pinned to a full commit SHA and every `docker://` image to a sha256 digest, as `--check-workflows` demands; a `uses` it cannot read is a finding; `n/a` without a workflow file. As in `--check-workflows`, a **reusable workflow** (`owner/repo/.github/workflows/x.yml@ref`) is not judged for pinning, also not a third-party one at a branch: the cell names every one it did not judge (the text of a cell is cut at 500 characters), and an `ok` cell with such a workflow gets a line among the details | same |

The list of repositories is `/orgs/{org}/repos?type=all`, all pages. The organization block adds to the `--check`
rows: the 2FA requirement (`ok` or `differs` when GitHub returns it, which it does to an owner), the organization's
Actions policy and allowed actions, its two fork pull request settings (`/orgs/{org}/actions/permissions[/...]`), and
its rulesets (`/orgs/{org}/rulesets`, shown only). The token policies stay `manual`: they have no REST API.

**What it cannot read.** The bypass actors behind the rules of a branch (the rules endpoint does not return them, so
a protected branch can still have a bypass); `enforce_admins` of classic protection, which is not judged; local actions
(`uses: ./...`) of a workflow, which are not followed; which `allowedActionPatterns` a repository needs (the number of
allowed patterns is shown, they are not compared); whether a reusable workflow it calls is allowed. An answer larger
than 1 MiB (the cap of every request of this script), a timeout or a lost connection stops the overview like the rate
limit does. What a cell shows is what GitHub returns to the signed-in account; the overview has not been run against
GitHub, only against the fake API of the tests (*Not verified*).

## Stages and their order

| Stage | What it changes |
|---|---|
| `actions` | per repository with `"settings": true`: the default `GITHUB_TOKEN` permissions, the Actions policy, the allowed actions, the fork pull request setting |
| `repository` | per repository with `"settings": true`: secret scanning and push protection |
| `rulesets` | every configured ruleset of every configured repository |
| `org` | the organization's default `GITHUB_TOKEN` permissions: the default of **every** repository of the organization; only with `--only org` |

`--only rulesets` never runs together with `--only actions`; the script refuses (also inside its write guard). The
rulesets require the check; if the check did not pass under the new Actions policy, no pull request could be merged,
not even the fix. So:

1. `--only actions --only repository`.
2. Run the workflow that produces the required check (for the security baseline: `security.yml`, check
   `baseline / gate`) by hand on the default branch and see it pass. Then open a small pull request (one line of
   documentation) and see the check pass in the `pull_request` run too: the rulesets want it there. This verifies
   `sha_pinning_required` and the allowed actions in this repository (see *Not verified*). If it fails, set the Actions
   policy back by hand and find out why before going on.
3. `--only rulesets`.
4. The merge test: open a pull request in which the required check fails, and try to merge it, also through the bypass
   of the review ruleset. It must be refused (*Two rulesets on the default branch*).
5. `--only org` on its own, after reading the row "repositories the stage org affects" of `--check`.

## Target settings

| Setting | Target | Endpoint | Stage |
|---|---|---|---|
| ruleset `protection` | active on `~DEFAULT_BRANCH`: only through a pull request (no approval), the required check from the App `requiredCheck.appSlug` (GitHub Actions), no force push (`non_fast_forward`), no deletion; **no bypass at all** | `POST`/`PUT /repos/{org}/{repo}/rulesets[/{id}]` | rulesets |
| ruleset `review` | active on `~DEFAULT_BRANCH`: at least 1 approval, the last push approved by someone else, stale approvals dismissed, code owner review; bypass only `OrganizationAdmin` with `bypass_mode: pull_request`, or none | same | rulesets |
| ruleset `tags` | active on its `patterns` (e.g. `refs/tags/v*`): no update, force push or deletion; creating a tag stays possible; no bypass | same | rulesets |
| ruleset `minimal` | active on `~DEFAULT_BRANCH`: no force push, no deletion; no bypass | same | rulesets |
| `GITHUB_TOKEN` of a repository | `default_workflow_permissions: read`, `can_approve_pull_request_reviews: false` | `PUT /repos/{org}/{repo}/actions/permissions/workflow` | actions |
| Actions policy | `allowed_actions: selected`, `sha_pinning_required: true`; Actions that are off stay off (a manual row) | `PUT /repos/{org}/{repo}/actions/permissions` | actions |
| allowed actions | GitHub's own actions, no "verified" actions, `patterns_allowed` = `allowedActionPatterns` | `PUT .../actions/permissions/selected-actions` | actions |
| fork pull requests | public repository: approval for all external contributors; private: fork runs off, no write token, no secrets | `PUT .../fork-pr-contributor-approval` or `.../fork-pr-workflows-private-repos` | actions |
| secret scanning | `secret_scanning` and `secret_scanning_push_protection` enabled | `PATCH /repos/{org}/{repo}` | repository |
| `GITHUB_TOKEN` of the organization | as for a repository; the default of every repository of the organization | `PUT /orgs/{org}/actions/permissions/workflow` | org |
| CODEOWNERS | the configured paths owned by exactly `@<owner>` on the default branch | read only | manual (pull request) |
| two-factor authentication | required | read only (`GET /orgs/{org}`) | manual: Organization settings > Authentication security; it removes members without 2FA |
| fine-grained tokens | approval on, maximum lifetime set (e.g. 90 days) | no API | manual: Organization settings > Personal access tokens > Settings |
| classic tokens | restricted | no API | manual: same |
| `manual` notes | each note of a repository's `manual` list | none | manual |

The endpoints, their documentation and the date it was read are in the header of the script.

## The write guard

Every request that is not a GET goes through one function, `writeAllowed()`. It allows only the shapes in the table
above, with exactly the target body, for the ids that this run read itself, only for a stage the run names, each at
most once, and only after this run read the setting and found it different. Before any write the script checks that
the organization and every configured repository answer the configured ids (a renamed or recreated repository is
refused) and that the signed-in account is an active owner of the organization. It never sends DELETE, never changes
membership, teams, runners or files, and never touches a repository the configuration does not name, apart from the
organization's default of the stage `org`.

A ruleset that exists under the configured name is updated in place and is never weakened. When the existing ruleset
does not fit the configured kind, the script does not change it: it has the other target (a branch ruleset named as
`tags`, a tag ruleset named as `minimal`), or it holds any rule other than `pull_request` and the configured bypass is
one it does not already have (the bypass would reach the required check or the history rules). That ruleset is one
`manual` row with the reason, the rest of the table and of the run go on, and an applying run of the stage `rulesets`
ends with 1. Name another ruleset in the configuration then. The write guard refuses such a write on its own. Ref
patterns are no conflict: the kind's patterns are added and the ruleset's own stay. Otherwise: a rule of another type
stays; a stricter value stays (a higher approval count, code owner review, last push approval, stale review dismissal,
thread resolution, the up-to-date branch policy, every check already required: the configured check is added to
them). The ref patterns the ruleset excludes are dropped (an exclusion can only narrow it), and the bypass actors are
set exactly as configured. Independent of the configuration, only a `review` ruleset may have a bypass, and only
`OrganizationAdmin` through a pull request.

When GitHub refuses a change (403, 409, 422: a plan limit or an organization setting), the script reports it, goes on
with the next change, skips a change that waits for the refused one (the allowed actions wait for the Actions policy),
and exits 1. When the answer to a write is lost, it stops at once and says the write may have taken effect: run
`--check`.

### Read-backs that differ from what was sent

Observed in an owner's run of 25 Dec 2026; the tests reproduce both.

- **Fork pull requests of a private repository.** With `run_workflows_from_fork_pull_requests: false`, GitHub accepted
  `require_approval_for_fork_pr_workflows: true` (204) and read it back `false`. With the runs off nothing runs, so
  nothing needs approval: the script neither sends nor compares that field; it only shows it.
- **The update rule of a tag ruleset.** Created with `{update_allows_fetch_and_merge: false}`, it reads back without
  parameters. The comparison treats no parameters, empty parameters and `false` as the same rule; only `true` differs.

## Two rulesets on the default branch

Bypass actors are set per ruleset, and the rules of all rulesets that target a branch are aggregated (GitHub docs,
*About rulesets*). The approvals live in `review`, the only ruleset that may have a bypass; the pull request, the
required check and the history protection live in `protection`, which has none. While a team has one reviewer, an
organization owner can merge their own pull request through the bypass of `review` (only through a pull request:
`bypass_mode: pull_request`; the bypass is in the organization's audit log), and still cannot merge without the check
or push directly. The documentation has no explicit sentence that the bypass of one ruleset does not bypass another;
step 4 of the order verifies it. With a second reviewer, set the bypass of `review` to `[]` and run `--only rulesets`:
the script removes it.

## Configuration

A JSON file; `configProblems()` rejects unknown keys and names every problem. `example.json` is a complete example.

```json
{
  "organization": { "login": "example-org", "id": 1001 },
  "requiredCheck": { "context": "baseline / gate", "appSlug": "github-actions" },
  "allowedActionPatterns": ["expertni-sluzby/security-baseline/.github/workflows/baseline.yml@v1", "step-security/harden-runner@*"],
  "repositories": [
    {
      "name": "example-app", "id": 2001, "settings": true,
      "rulesets": {
        "protection": { "name": "main-protection", "bypassActors": [] },
        "review": { "name": "main-review", "bypassActors": [{ "actor_id": null, "actor_type": "OrganizationAdmin", "bypass_mode": "pull_request" }] },
        "tags": { "name": "release-tags", "patterns": ["refs/tags/v*"], "bypassActors": [] }
      },
      "codeowners": { "file": ".github/CODEOWNERS", "owner": "example-owner", "paths": ["/.github/workflows/", "/.github/CODEOWNERS"] }
    },
    {
      "name": "example-publish", "id": 2002,
      "rulesets": { "minimal": { "name": "publish-main-protection", "bypassActors": [] } },
      "manual": [{ "setting": "pull request required", "current": "not set", "target": "not set: a tool writes straight to the default branch" }]
    }
  ]
}
```

- `organization`, each repository: name and numeric id (`gh api repos/<org>/<repo> --jq .id`, `gh api orgs/<org> --jq .id`).
- `requiredCheck`: the check the `protection` ruleset requires, and the slug of the App whose check runs satisfy it.
- `allowedActionPatterns`: required when a repository has `"settings": true`; patterns as GitHub reads them
  (`owner/repo@*`, `owner/repo/path@ref`); GitHub's own actions are allowed separately and must not be listed.
- `repositories`: the first one is the one whose full name confirms an applying run. `"settings": true` puts its
  Actions and security settings under the stages `actions` and `repository`; without it only its rulesets, CODEOWNERS
  and notes are read. A repository with `"settings": true` that cannot be read refuses the run; another one is an
  `unreadable` row.
- `rulesets`: any of `protection`, `review`, `tags` (with `patterns`), `minimal`, each with its own name and
  `bypassActors`; an optional `note` is text for people. A repository with `review` must also have `protection`, so
  that the required check stays in force without a bypass.
- `codeowners` (optional): `file` (`.github/CODEOWNERS`, `CODEOWNERS` or `docs/CODEOWNERS`), `owner` (a login) and
  `paths` (from the root, as written in the file). The signed-in account other than `owner` is a manual row.
- `manual` (optional): rows for settings the script cannot read or deliberately leaves, each always `manual`.
- `description` anywhere it is allowed: text for people.

## Not verified

The tests run against a fake API only. Not measured against GitHub: the answers for other plans than Team (rulesets
are for Team and Enterprise; secret scanning of a private repository needs GitHub Secret Protection); whether
`patterns_allowed` applies to a private repository (the REST reference says "The patterns_allowed setting only applies
to public repositories"); whether `sha_pinning_required` applies to a reusable workflow called by a tag
(`baseline.yml@v1`); whether the bypass of one ruleset leaves another one in force; whether a ruleset's GET returns
`bypass_actors` to every owner; the slug `github-actions`, which the REST reference does not name. Steps 2 and 4 of
the order verify the ones that matter for a merge.

## Tests

    node --test github-hardening/test/unit.test.mjs

They cover the overview too: a second fake GitHub with several pages of repositories, an archived one, an empty one,
one with the whole target, one with nothing, one that answers 403, a baseline caller with an unpinned action, a check
that any source may satisfy, a tag ruleset that protects no tag, the targets of `--config`, lists longer than the
overview reads, stops inside the list and the organization block, the JSON and its mode, the rate limit and that the
overview sends only GET.

The self-test workflow (`.github/workflows/self-test.yml`, job `github-hardening`) runs them on every pull request.
