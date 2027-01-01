# baseline.yml — L1 scanners

Reusable workflow implementing L1 of [PLAN.md](PLAN.md) §7.1.

## Use

```yaml
# .github/workflows/security.yml in the consumer repo
name: security
on:
  pull_request:
  push:
    branches: [main, develop]
  schedule:
    - cron: "0 3 * * *"      # nightly: full-history secret scan, fresh advisories
  workflow_dispatch:
permissions: {}
jobs:
  baseline:
    uses: expertni-sluzby/security-baseline/.github/workflows/baseline.yml@v1  # major tag: every v1.x release (see Versions)
    permissions:
      contents: read
    with:
      defectdojo-url: ${{ vars.DEFECTDOJO_URL }}
      # enforce: true          # once the backlog is triaged
      # baseline-rules: enforce  # once the baseline's own rules find nothing (see Baseline rules)
      # grype: enforce           # once Grype's findings are triaged (see SBOM and Grype)
    secrets:                   # explicit, never `secrets: inherit`
      DEFECTDOJO_TOKEN: ${{ secrets.DEFECTDOJO_TOKEN }}
```

`DEFECTDOJO_URL` (variable) and `DEFECTDOJO_TOKEN` (secret) are set once per organization.
Make the `baseline / gate` check required with a branch ruleset.

## Consumers

The repositories that use this workflow and the ref each one calls: [consumers.md](consumers.md). Adopting the
baseline, changing the ref or dropping it means updating that list too.

## Versions

Consumers call the baseline through its major tag, `@v1`. Every v1.x.y release moves `v1` to the release commit, so a
release reaches every consumer at its next run (pull request, push or the nightly run), with no change and no CI run in
the consumer. The release tags `v1.x.y` never move (ruleset `release-tags-immutable`); only an admin moves `v1`
(ruleset `major-tags`). A consumer that has to stay on one release pins its commit SHA with the release in a comment,
as all consumers did before v1.3.0, and moves the pin in a pull request.

Because a v1 release reaches everyone at once, it may:

- fix, speed up or extend what is reported;
- add inputs whose defaults keep the current behaviour or make it less strict;
- add something that can newly **block** a consumer (a new rule, a stricter threshold, a new blocking scanner) only in
  a reporting mode first (as `baseline-rules: report`), and make it blocking in a later release announced in advance.

It never removes or renames an input, an output or the check `baseline / gate`: that is v2, a new tag that consumers
move to in a pull request.

**Releasing** happens on GitHub: a pull request adds or changes `releases/next.md` (first line the title, the rest the
notes, both in Czech; [releases/README.md](../releases/README.md)). The code owner's review covers the change and the
release. The push of the merge to main starts `release.yml`: it counts the version from the latest release (the
commits since then: `feat` → minor, otherwise patch; or `patch:` / `minor:` on the first line; a breaking change is
v2 and never automatic), waits until the self-test (its gate and the `osv-maven tests`) passed on that commit, creates the release there and moves
`v1`. A pull request that does not touch the file releases nothing. Tags are created and moved
by the GitHub App `expertni-sluzby-baseline-release` (Contents write on this repository only), the bypass actor of the
rulesets `release-tags-creation` and `major-tags`; its key is a secret of the environment `release` (main only).

**Rollback:** Actions → release → Run workflow with `rollback: x.y.z` (`gh workflow run release.yml -f rollback=1.3.0`)
moves `v1` back to that release; consumers get it at their next run. `scripts/release.sh status` shows the releases,
where `v1` points and the ref every consumer calls; its `release` and `rollback` are an admin's fallback.

zizmor reports a reusable workflow called by a tag as `unpinned-uses` (high). The baseline drops that one finding for
its own `.../baseline.yml@vN`; every other unpinned reference stays a finding.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `product` | repository name | DefectDojo product (created on first upload) |
| `product-type` | repository owner | DefectDojo product type = organization; the token can write only here |
| `defectdojo-url` | empty | empty = no upload |
| `enforce` | `false` | block on dependency / IaC / SAST / workflow findings at or above `fail-on` |
| `fail-on` | `high` | `high` or `critical` |
| `baseline-rules` | `report` | how findings of the baseline's own rules count (see *Baseline rules*): `report` lists and annotates them without blocking, `enforce` makes them block like the other findings of their scanner (Semgrep ones with `enforce` at `fail-on`, gitleaks ones on every pull request and push). Any other value fails the gate. |
| `runs-on` | `"ubuntu-24.04"` | runner of every job as JSON; `'["self-hosted", "linux"]'` runs on the organisation's ARC runners (Ubuntu 24.04, Docker in Docker) instead of paid GitHub-hosted minutes. Missing packages (python3-venv) are installed there; Harden-Runner audits only on GitHub-hosted runners. Only for private repositories: the organisation's runner group refuses public ones, which is right (a fork's pull request would run on our runner), and GitHub-hosted minutes are free for public repositories. |
| `sast-pull-request` | `diff` | what Semgrep scans on a pull request: `diff` only the files the PR changes, compared with its base, and only findings the PR introduces count; `full` the whole repository at the PR's head (see *SAST scope*) |
| `sast-push` | `off` | what Semgrep scans on a push: `off` nothing (the scheduled run scans the whole repository and is what DefectDojo records); `full` the whole repository |
| `grype` | `report` | how Grype's findings count (see *SBOM and Grype*): `report` lists and annotates them without blocking, and a failed `sbom` job does not fail the gate; `enforce` makes them block like the other scanners' findings (with `enforce`, at `fail-on`: High/Critical), and a failed `sbom` job fails the gate. Any other value fails the gate. |
| `sast-jobs` | `2` | Semgrep worker processes (`--jobs`), each about one CPU; without a limit Semgrep starts one per CPU it sees, on a shared runner node all of the node's CPUs |
| `maven-registry` | empty | mirror of Maven Central that osv-scanner reads poms from (see *Maven mirror*); empty = Maven Central |
| `maven-managed` | `report` | how the advisories count that only the second Maven scan sees (see *Maven versions from a parent*): `report` lists and annotates them without blocking; `enforce` makes them block like the other dependency findings (with `enforce`, at `fail-on`), and so does a `pom.xml` of that scan that was not fully checked and is not exempt. Any other value fails the gate. |

## What runs

| Job | Tool | Scope | Blocks |
|---|---|---|---|
| secrets | gitleaks (the repository's `.gitleaks.toml`, then the baseline's rules), TruffleHog `--only-verified` | PR: the PR's commits · push: the pushed commits · schedule/dispatch: full history | **always** on PR/push; full-history hits are warnings; baseline-rule hits only with `baseline-rules: enforce` |
| dependencies | osv-scanner | all lockfiles, recursive; a `pom.xml` with its transitive dependencies as far as osv-scanner resolves them (limits: *Maven versions from a parent*); a root `osv-scanner.toml` applies to all of them | with `enforce`: CVSS ≥ 7 (≥ 9 for `critical`); what only the second Maven scan sees: only with `maven-managed: enforce` too |
| iac | Trivy `config` | Dockerfile, Helm, Kubernetes, Terraform | with `enforce`: HIGH/CRITICAL |
| sast | Semgrep `p/default` + the baseline's rules | PR: the changed files against the base, new findings (`sast-pull-request: diff`) · push: nothing (`sast-push: off`) · schedule/dispatch: whole repo; `.semgrepignore` respected | with `enforce`: ERROR/HIGH/CRITICAL; baseline-rule hits only with `baseline-rules: enforce` too |
| workflows | zizmor | `.github/workflows/**` | with `enforce`: high |
| sbom | Syft (CycloneDX SBOM), Grype over the SBOM | the repository as checked out: lockfiles, manifests, binaries, GitHub Actions references; `.syft.yaml` and `.grype.yaml` respected | only with `grype: enforce` and `enforce`: High/Critical (Critical for `critical`) |
| defectdojo | `reimport-scan` | not on pull requests | — (fails red if DefectDojo rejects an upload) |
| gate | — | — | the one check to require; names what blocked, where the full list is and what to do (see *Reading a failed run*); a scanner job that did not finish fails it (the `sbom` job only with `grype: enforce`) |

Each push / scheduled run updates one DefectDojo engagement per branch (`ci/<branch>`), one
test per tool; findings missing from a later run are closed. A run without a Semgrep report (a push with
`sast-push: off`) leaves the Semgrep test as it is; the scheduled run updates it. Secret findings are the exception:
a push scans only the pushed commits, so its upload adds and reopens secret findings but never
closes one; only a full-history scan (schedule, dispatch, a push without a usable base) closes
them. osv-scanner closes none while a `pom.xml` is not fully checked (*Maven versions from a parent*).

A leaked secret that has been rotated stays in the git history and keeps being reported. Once it
is rotated (and only then), add its gitleaks fingerprint (`commit:file:rule:line`, in the run's
`baseline-secrets` artifact) to `.gitleaksignore` in the consumer repo; the next full-history
scan closes the finding.

A dependency advisory whose vulnerable code the consumer cannot reach is ignored in
`osv-scanner.toml` at the repository root (`[[IgnoredVulns]]` with `id`, `reason` and an
`ignoreUntil` date, after which it is reported again). osv-scanner itself reads such a file only
next to each lockfile, so the workflow passes the root one with `--config`, covering every
lockfile. An advisory that is merely inconvenient is not ignored: it is fixed, or accepted in
DefectDojo.

To ignore an advisory in one project only, put the `osv-scanner.toml` next to that project's lockfile or `pom.xml`: it
applies to that directory, and the same advisory elsewhere is still reported. This works only in a repository without a
root `osv-scanner.toml`: a root file replaces all the others, which are then not read.

## Baseline rules

Rules the baseline adds to its scanners, for classes of bugs that the generic rule sets miss. They live in
[`rules/`](../rules) with their tests in [`tests/`](../tests), and the workflow checks them out from the commit of
`baseline.yml` that is running (`job.workflow_repository` at `job.workflow_sha`): a consumer that pins a commit gets
the rules of that commit, nothing newer; a consumer on `@v1` gets the rules of the release `v1` points at. If they cannot be checked out at that commit, the job fails and so does the
gate.

| Scanner | Rule ID | Severity | Finds |
|---|---|---|---|
| Semgrep (C#) | `security-baseline.framework-default-password-fallback` | ERROR | a fallback to a known framework default password: `config[...] ?? <default>`, `??=`, `GetValue(key, <default>)`, a `?:` whose condition does not name the Development environment; the default being the literal, a constant or read-only field of the same file holding it, ABP's `IdentityDataSeedContributor.AdminPasswordDefaultValue`, or a constant named as a default password (`DefaultAdminPassword`) |
| Semgrep (C#) | `security-baseline.framework-default-password-literal` | WARNING | ABP's default password as a literal in code (a constant that holds it is reported once, where it is defined; comparisons are not reported) |
| Semgrep (JSON) | `security-baseline.framework-default-password-in-appsettings` | WARNING | the default password as a value in `appsettings*.json` (not `appsettings.Development*`, `.Local*`, `.Test*`) |
| Semgrep (JSON) | `security-baseline.framework-default-password-in-production-appsettings` | ERROR | the same in `appsettings.Prod*.json` |
| gitleaks | `security-baseline-framework-default-password` | (secret) | ABP's default password anywhere in the scanned commits, except tests, the Development configuration and prose (`.md`, `.txt`, ...) |

**Known framework default passwords** are public, so no secret scanner looks for them: gitleaks and TruffleHog look for
high-entropy or verifiable secrets. The rules cover ABP Framework's default (the admin password of its identity
seeder and the client secrets of its solution templates) and ASP.NET Boilerplate's default user password; the latter
only as a fallback or an appsettings value, because it is also a common password that password dictionaries (zxcvbn)
list. The shape they catch: a seeder that takes a client secret as `configuration["...:ClientSecret"] ?? defaultPassword`, so every
environment where the key is missing gets a password anyone can look up, and keeps it.

The fix: take the secret from a managed secret (a sealed or Kubernetes Secret, a key vault); outside the Development
environment fail, or skip the client, when it is missing; keep a default only behind a Development check (inside
`if (env.IsDevelopment())`, `if (isDevelopment ...)`, or a `?:` whose condition names Development) or in
`appsettings.Development.json`. Test code is out of scope: `test/`, `tests/` and `testing/` trees, `*.Tests` (and
similar) projects, `*Tests.cs` files; so is generated C# (`*.Designer.cs`, `*ModelSnapshot.cs`, `*.g.cs`).

A spot that stays (accepted risk, a Development guard the rule does not recognise, such as an early return): a
`nosemgrep: <rule>` comment with the reason on its line (the rule name without `security-baseline.` is enough); for
gitleaks its fingerprint in `.gitleaksignore`, or `gitleaks:allow` on the line. A JSON file takes no comments: fix it,
or list the path in `.semgrepignore`.

### Rollout of a new rule

On a pull request the scanners look at the whole repository (Semgrep only with `sast-pull-request: full`), so a new
rule would block every pull request of a consumer with an old finding of its kind until that finding is fixed. Therefore:

1. A release that adds rules is a minor bump (PLAN.md §6.6). Consumers on `@v1` run the new rules at their next run
   (*Versions*), so a new rule must not block anyone at first; a consumer that pins a commit sees them in the pull
   request that moves its pin.
2. With `baseline-rules: report` (the default) the rules' findings are reported (annotations, the Summary page,
   DefectDojo) and never block. A consumer moves to the new release without fixing anything first.
3. A consumer whose run shows no baseline-rule findings, or that has fixed or accepted them, sets
   `baseline-rules: enforce`.
4. Once every consumer in [consumers.md](consumers.md) is on `enforce`, or has set `report` explicitly, a later minor
   release, announced in advance, makes `enforce` the default. From then on a new rule that can block starts as
   report-only for a release (announced), so that consumers on `@v1` see its findings before it blocks them.

### Tests

Each rule has positive and negative fixtures, run by the baseline's own workflow (self-test) with the pinned scanners:
`semgrep scan --test --config rules/semgrep/ tests/semgrep/` (annotations `ruleid:` / `ok:` in the fixtures), and
gitleaks over `tests/gitleaks/src`, whose findings must be exactly the `file:line` list in `tests/gitleaks/expected.txt`.
The self-test runs with `baseline-rules: enforce`, so this repository is held to its own rules. A rule added here
comes with its fixtures, and spells what it looks for so that its own rule file does not match it.

### SAST scope

Semgrep is the heaviest scanner: a scan of the whole repository takes minutes and one CPU per worker, and every
consumer's pull requests run it on the same shared runners. So by default:

- **Pull request** (`sast-pull-request: diff`): Semgrep scans only the files the pull request changes against its base
  (the first parent of GitHub's merge commit, `semgrep --baseline-commit`) and reports only the findings that the base
  does not have. A pull request that changes only documentation scans nothing. A finding that predates the pull request
  does not block it; the scheduled run reports it. `full` scans the whole repository at the head, as before v1.2.0.
- **Push** (`sast-push: off`): no Semgrep. `full` scans the whole repository.
- **Schedule and manual runs**: always the whole repository; these runs are what DefectDojo records. Call the baseline
  from a `schedule` trigger (as in the example above), otherwise the whole repository is never scanned.
- `sast-jobs` (2) caps Semgrep's worker processes; each takes about one CPU.

Scans of a pull request that a newer push to it has made obsolete are cancelled (`concurrency`, per job and pull
request); push, scheduled and manual runs are never cancelled.

### Maven mirror

osv-scanner reads the parent and dependency poms of a `pom.xml` from Maven Central. Self-hosted runners share one
address, and Maven Central answers such an address with 429; the `dependencies` job then crashes and blocks the pull
request although nothing is wrong with it. A consumer whose runners have a mirror next to them passes its URL in
`maven-registry` (without a trailing path to an artifact, e.g. `http://<mirror>/maven2`). The job first asks the mirror
for one pom and reads Maven Central when it does not answer. The advisories come from osv.dev either way.

### Maven versions from a parent

osv-scanner drops a dependency without a version before it resolves transitive dependencies, and never resolves a
`pom.xml` that has none left. A `pom.xml` that takes every version from a parent or a BOM, the usual Spring Boot
service, was therefore reported clean without being checked: no finding, no error (2.6.0 to 2.8.1, and its main branch
on 2026-12-30).

The job closes that gap with a second scan ([`scripts/osv-maven.py`](../scripts/osv-maven.py)) of exactly those poms, in
a repository that has one. Each is scanned by itself, in a copy of the repository's poms. The scanned copy gets a marker
dependency with a version, so that osv-scanner resolves it, and the `<type>` of a dependency is left out, because
osv-scanner resolves only jars. The scan neither starts Maven nor runs anything of the repository. The result is
osv-scanner's own resolution, as for every other `pom.xml`.

The scan ends after ten minutes. The poms finished by then count, the rest is reported as not checked. A repository with
hundreds of such poms does not finish in that time.

**What osv-scanner reports as not checked is visible.** A `pom.xml` it could not resolve, or a direct dependency it could
not find, is a warning on the file, a row on the Summary page (section *Dependencies*, with the reason) and a warning of
the gate. This covers the first scan too, where a failure used to be hidden when another finding existed.

- A direct dependency that the registry does not know, for example one from a private registry, is named, and the rest of
  the `pom.xml` is checked.
- A module of the same repository in the same version is not named, because its own `pom.xml` is checked.
- When the registry does not know a dependency of a dependency, the whole `pom.xml` is usually reported as not checked.

**What stays silent**, because osv-scanner does not report it: a dependency of a dependency that it skips without an error,
an imported BOM that the registry does not know, a dependency of a type other than `jar` in a `pom.xml` of the first scan,
and profiles that Maven activates by a file or a JDK.

**Exempting a `pom.xml`.** What can never be checked is accepted in `.osv-maven-ignore` at the repository root, one line
for each `pom.xml`, always with a reason:

```
# <pom.xml> [<groupId:artifactId> ...] # <reason>
services/billing/pom.xml com.example.internal:audit-client # our own library, scanned in its own repository
legacy/pom.xml # not built any more
```

With libraries, the line covers only those: when anything else is unchecked too, the `pom.xml` is reported again. Without
libraries it covers everything, also an outage of the registry, deps.dev or osv.dev: on such a day nothing of that
`pom.xml` is checked and nobody is warned. So name the libraries where you can. It is not an ignore list for findings: an
advisory found in the `pom.xml` still counts. The Summary page lists what is exempt; a line that is malformed or names no
`pom.xml` of the repository is a warning.

**DefectDojo.** A finding of a `pom.xml` that was not checked is missing from the report, which is not the same as fixed.
So while anything is unchecked and not exempt, the upload adds osv-scanner findings and closes none. The job *upload to
DefectDojo* warns about it in every such run, because otherwise fixed findings would stay open unnoticed. Make the library
resolvable or exempt it, and the next run closes them.

**What blocks.** With `maven-managed: report` (the default) nothing the second scan finds, misses or breaks on blocks. An
advisory that the first scan finds too (in a lockfile or another `pom.xml`) blocks with `enforce`, as it did before. With
`maven-managed: enforce` and `enforce`, the findings of the second scan block at `fail-on`, and so does a `pom.xml` of that
scan that is not fully checked; the gate names it. A failure of the first scan is only a warning when osv-scanner itself
does not fail with it. Making `enforce` the default is a later minor release, announced in advance.

## SBOM and Grype

The `sbom` job runs Syft over the repository as checked out and writes a CycloneDX SBOM (`sbom.cdx.json` in the
`baseline-sbom` artifact, kept 7 days like the other reports). Grype matches the SBOM against its own vulnerability
database (GitHub advisories, NVD, distribution feeds), and its findings go to DefectDojo as the test `grype` (scan type
*Anchore Grype*).

Grype runs next to osv-scanner, not instead of it. They read the same lockfiles with different databases, so they
mostly report the same advisories (one upgrade closes both), and each one catches advisories the other misses. Grype
also checks the GitHub Actions the workflows reference, and binaries committed to the repository. What a source
checkout cannot show: a .NET project without `packages.lock.json` gives Syft nothing to read (osv-scanner neither),
and the packages of a built container image are not in the repository at all (*Not yet*).

**Rollout.** The job is new in a v1 release that reaches every consumer at once (*Versions*), so it starts as
report-only: with `grype: report` (the default) its findings at the threshold are annotated as warnings, listed on the
Summary page (section *SBOM and Grype*) and uploaded to DefectDojo, and they never block; a failed `sbom` job (Grype's
database not downloadable, for example) is a warning of the gate, not a failure. A consumer that has triaged Grype's
findings sets `grype: enforce`; then they block with `enforce` at `fail-on`, as the other scanners' findings do. Making
`enforce` the default is a later minor release, announced in advance.

**Ignoring a match.** A match that does not apply (unreachable code, a false match) is ignored in `.grype.yaml` at the
repository root, with a reason:

```yaml
ignore:
  - vulnerability: GHSA-xxxx-xxxx-xxxx
    package:
      name: some-package
    reason: "the vulnerable function is not called (checked 2026-12-03)"
```

A path that should not be catalogued (fixtures, vendored samples) goes to `.syft.yaml` (`exclude: ['./samples/**']`).
An advisory that is merely inconvenient is not ignored: it is fixed, or accepted in DefectDojo.

## Reading a failed run

Only the gate turns red; the scanner jobs stay green and carry the detail. Look, in this order, at:

1. **The annotations** of the run (on a pull request also in the Checks tab). The gate names what
   blocked, with the first three findings, the threshold and the fix, e.g.
   `1 advisory at or above CVSS 7.0 in 4 lockfiles: SixLabors.ImageSharp@3.1.11 GHSA-v76p-62qx-wwq2 (CVSS 7.5, fixed in 3.2.0, 4.1.1)`.
   Each scanner job annotates its blocking findings (the first ten) on the file and line.
2. **The Summary page** of the run: a section per scanner with the full table (advisory, fixed
   version and lockfiles; check, location and resolution; rule, location and message) and the fix
   that applies, and a *Gate* section with the verdict per scanner.
3. **The artifacts** `baseline-*`: the raw reports, kept 7 days, for tooling.

On a pull request the scanners look at the whole repository at the PR's head, not only at its
changes (SAST only at the changes, unless `sast-pull-request` is `full`: *SAST scope*), so a blocking finding may
predate the PR: an advisory published yesterday blocks every branch today. Fix it in the PR, or merge the fix to the base branch and update the branch
(gating on new findings only: see *Not yet*).

| Scanner | Fix | Confirmed false positive, accepted risk |
|---|---|---|
| secrets | rotate first, then remove from the code (PLAN.md §8) | once rotated: the fingerprint in `.gitleaksignore` (above) |
| dependencies | upgrade to the fixed version the table shows (a Maven version that a parent or a BOM sets: upgrade that) | unreachable code: `osv-scanner.toml` (above); merely inconvenient: accept in DefectDojo |
| dependencies: a `pom.xml` not checked | make the library or the registry reachable (*Maven versions from a parent*) | `.osv-maven-ignore` with a reason |
| iac | as the resolution says | the check ID in `.trivyignore`, with a comment saying why |
| sast | as the rule says | `nosemgrep: <rule-id>` on the line; a path in `.semgrepignore` |
| baseline rules | as the rule says (*Baseline rules*) | `nosemgrep: <rule>` with the reason; gitleaks: the fingerprint in `.gitleaksignore` |
| workflows | as the audit says ([docs.zizmor.sh/audits](https://docs.zizmor.sh/audits/)) | `# zizmor: ignore[<audit>]` on the line |
| sbom (Grype) | upgrade to the fixed version the table shows | a match that does not apply: `.grype.yaml` with a reason (*SBOM and Grype*); merely inconvenient: accept in DefectDojo |

## Supply chain

Scanners are release binaries (Semgrep: an image, pulled through the company Harbor's public proxy of Docker Hub) pinned by version and sha256 and at least
14 days old when pinned; actions are pinned by commit SHA; no third-party scanner actions;
no `${{ }}` inside `run:`. The vulnerability data is fetched at run time, not pinned: osv-scanner queries osv.dev, Grype
downloads its database from `grype.anchore.io` into the job's temporary directory (never a shared cache) and refuses one
older than five days. Reports are artifacts (public on a public repo): gitleaks runs with
`--redact`, TruffleHog values are replaced before upload.

## GitHub settings (github-hardening)

`baseline / gate` protects a repository only if the default branch requires it and nobody can push around it. The
tool [`github-hardening/`](../github-hardening/README.md) reads and, run by an organization owner, sets the GitHub
settings around it: the rulesets of the default branch and the release tags, the default `GITHUB_TOKEN`
permissions, the allowed actions pinned to a SHA, the fork pull request setting and secret scanning. A consumer copies
`github-hardening.mjs` from a commit it has read, records that commit and the file's sha256, and keeps its own
configuration (its organization, repositories and ids). It never runs the script from `@v1` or `main`: the script runs
with an owner token. Its offline mode `--check-workflows` checks, without a token, that every action a workflow uses
is allowed and pinned; run it in the consumer's CI. Its mode `--overview <organization>` only reads: it shows, for
every repository of an organization, which of these settings it meets and whether it calls the baseline with pinned
actions, before anything is enforced (an organization owner runs it; exit 0 whenever it completed). The consumers of
the tool and the commit each one copied: [consumers.md](consumers.md).

## Not yet (v1.x)

More of our own rules (PLAN.md §7.1; the first ones: *Baseline rules*), scans of built container images (Syft's SBOM and
Grype on the image, which is where they find most: OS packages and runtimes that no lockfile lists), `grype: enforce` as
the default (*SBOM and Grype*), gating on *new* findings only
(today `enforce` blocks on every finding at the threshold, Semgrep on pull requests excepted (*SAST scope*) — start with
`enforce: false`),
Harden-Runner `block` mode with an egress allowlist.
