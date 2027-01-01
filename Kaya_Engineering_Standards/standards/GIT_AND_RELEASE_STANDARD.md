# Git and Release Standard

## Branching

Use focused branches from the current main branch.

Do not combine unrelated work into one branch.

## Commits

Commits should be coherent and buildable where practical.

Use imperative, descriptive subjects.

Do not include generated attribution that misrepresents authorship or review.

## Pull requests

Pull requests should remain draft until the implementation, tests and documentation are ready for review.

A PR must describe security, data, deployment and compatibility impact.

## Review

At least one informed review is recommended for security-sensitive or architectural changes, even when the primary implementation is AI-assisted.

Review comments should identify concrete risk or required behaviour.

## Feature development and release management

These are two separate activities. The owner approved this on 1 January 2027.

| | Feature development | Release management |
| --- | --- | --- |
| Decides | What to build, and whether it is accepted | What to publish, when, and under which version |
| Starts | When the owner approves the work | When the owner asks for a release |
| Ends | With accepted work on `dev` | With a published version |

- Feature work doesn't wait for a release or dependency update that it doesn't need.
- Don't name a target version in code, commits or documents. The owner chooses the version after
  acceptance testing.
- Accepting a feature doesn't approve a release. Approving a release doesn't accept unfinished work.
- Each approval covers only what it names. Committing, pushing, merging, tagging, publishing and
  deploying are separate steps.
- `dev` can hold accepted work for a later release. Before a release candidate, list what it contains.
- Documentation, tests and the security assessment belong to the feature. Release notes, the
  version and the final checks belong to the release.

## Versioning

Kaya releases should follow the repository's chosen semantic versioning approach.

- patch: compatible fixes;
- minor: compatible features;
- major: incompatible changes.

Pre-1.0 releases may move quickly, but breaking changes still require documentation and migration care.

Kaya uses a Development -> Release Candidate -> Stable lifecycle for new public
versions. Active development remains on the `dev` branch (with historical
versioned `dev*` branches retained where they already exist).

- Successful `dev` pushes publish the mutable `dev` development image and a
  commit-specific `dev-<short-sha>` image. These are CI artifacts, not releases.
- Versioned development tags `vX.Y.Z-dev.N` may still be used for an explicit
  internal snapshot, but are not required for normal Development work.
- Release candidates use immutable tags `vX.Y.Z-rc.N` and are GitHub prereleases.
- Stable releases use `vX.Y.Z` and are normal GitHub releases.

The release flow is:

```text
dev -> automatic kaya:dev -> vX.Y.Z-rc.N -> RC validation -> Dev -> Main -> vX.Y.Z
```

An RC that fails validation is never edited or reused. Fixes return to the
development branch and produce the next RC number. Stable promotion must not
add functional changes after RC approval. If functional code changes, the RC
must be rejected, the fix must return through Development, and a new RC must
be tested.

The public updater remains stable-only. Development images and prerelease tags must not become the
Docker `latest` image or be treated as mandatory upgrade steps. Only a
published, non-draft, non-prerelease `vX.Y.Z` release may publish `latest`.
Development and RC images receive only their version-specific tags.

Release notes may be brief and internal for Development builds, should identify
the validation scope for RCs, and must be polished public notes for Stable. The
final Stable wording may be completed during RC validation without changing
the tested application source.

Release creation is an owner-controlled operation. Coding agents must read the
current release phase, must not independently promote Development to `main`,
and must not create a stable release unless explicitly instructed. Before
stable promotion, the approved RC tag and the promotion source tree must be
compared; any functional difference requires a new RC. Required Dev -> Main
checks, including tests, lint/type/security checks and Docker/workflow checks,
must pass before recommending promotion.

## Release checks

Before release:

- tests pass;
- dependency vulnerabilities are reviewed;
- migrations are tested;
- version references are consistent;
- Docker image builds;
- upgrade path is documented, and complies with
  [the mandatory upgrade process](#installation-and-upgrades);
- release notes are complete;
- backup and rollback implications are understood.
- the rendered release Compose bundle contains every standard service, including
  Flow Collector without an optional profile;
- all first-party services resolve to the exact release image version;
- the installer, upgrade script, upgrade command and both Compose files are present at the same
  release commit;
- canonical guide links resolve before an RC or Stable release is considered
  ready.

### Installation and upgrades

**The upgrade command is mandatory.** The owner approved this process on 30 December 2026. Any
deviation needs the owner's explicit approval.

| Command | Result |
| --- | --- |
| `sudo kaya-upgrade` | Latest stable release. A DEV installation stays on DEV |
| `sudo kaya-upgrade --dev` | Latest published DEV build |
| `sudo kaya-upgrade --check` | Shows what would happen, and changes nothing |
| `sudo kaya-upgrade --dev --commit SHA` | One DEV build |

- **Newest script, every time.** The command (`kaya-launcher.sh`) gets the newest suitable
  upgrade script on every run.
- **Checked before it runs.** Every download is complete and checked before anything in it runs.
- **Updates itself.** The command installs a newer version of itself, after the same checks.
  Raise `VERSION` whenever the file changes. It never installs a lower version.
- **No fallback.** A failed download or check stops the upgrade. Never use an older script instead.
- **Folder and channel are kept.** Never move a DEV installation to stable without a
  confirmation.
- **One revision.** The script, the Compose files and the image belong to the target commit.
- **Safeguards stay.** Keep the backup, migration, recovery, security and health checks.
- **Visible.** Progress, elapsed time, warnings and failures are shown throughout, as in section
  5.7 of the [engineering standards](../KAYA_ENGINEERING_STANDARDS.md).
- **One setup.** Existing users set the command up once. Document no other upgrade procedure for
  supported versions, and never `curl | sudo bash`.
- **Proof for every release.** The automated tests in `tests/test_managed_upgrade.py` and
  section A of the [release acceptance plan](../../docs/release-acceptance.md) must both pass.

How it is built:

- There is one upgrade engine, `upgrade-kaya.sh`, for stable and DEV builds, and one installer.
  The command only downloads, checks and starts the engine. Never add upgrade steps to it.
- The setup in the guides checks the command against a SHA-256 in the text. Update that value in
  the same change as the file. A test runs the setup from the guides.
- The command and its settings belong to root, and only root can change them. It refuses to run
  otherwise.
- A syntax check is not an integrity check, and a matching Git ID is not a signature. Do not
  describe either as more than it is.
- The script, the Compose files and the image of an upgrade come from the same commit: the one
  that the release tag names, or the one that a published DEV image was built from. Check the
  files against GitHub's record of that commit, and the image against its revision label.
- The script that is started finds the target and hands over to the target's own script. If
  any download or check fails, stop. Never fall back to another copy.
- Every later script receives `vX.Y.Z`, `--dev --commit SHA` and `--check` from an earlier one.
  Keep these options working.
- Keep the outer braces in all three scripts. They stop Bash from running an incomplete download. A
  test checks this.
- `docker-compose.yml` belongs to Kaya, and is replaced by an upgrade if the user has not
  edited it. `.env` and `docker-compose.override.yml` belong to the user. Never overwrite the
  user's settings, or a Compose file that they edited. If an edited file lacks something the
  release needs, stop and say what. Never report success.
- Put a new user setting in `.env` with a safe default, so that nobody needs to edit the
  Compose file.
- When `docker-compose.yml` changes, add its new value to `OFFICIAL` in `upgrade-kaya.sh`. A
  test checks this. If a service or default changes, test an upgrade from the previous
  release and check that every running Kaya container uses the new image.
- Do not put a standard service behind a Compose profile. A plain `docker compose up -d`
  would leave it on an old version.
- An upgrade makes its checks and downloads before it changes anything, and never starts an
  older version on a newer database schema.

### Repository hygiene

- Do not commit test output, logs, screenshots made for review, databases or dumps.
  Add an ignore rule when a tool creates them inside the repository. Limit the rule to
  the top folder with a leading `/`, so it cannot hide source folders.
- Before a release candidate, look for files that nothing uses. Check imports,
  templates, tests, workflows, Compose files, scripts and documentation, not only the
  application. Record each removal and its reason.
- Never remove migrations, historical fixtures, release notes, or install, upgrade,
  backup and recovery tools as unused files.

### Release candidate acceptance

- Record results for the exact commit and image digest, using
  [the release acceptance plan](../../docs/release-acceptance.md).
- State for each check whether it was automated, simulated or run on real systems. A
  simulated result does not replace a required test on real systems.
- If the code or an image changes after a check, repeat that check.
- The recommendation is PASS, CONDITIONAL PASS or FAIL. Use CONDITIONAL PASS only when
  every condition is named and has an owner.

### Remaining security risks

The owner approves each remaining risk separately, before the release. Blanket approval
is not valid. Record it in
[the security follow-ups](../../docs/security/FOLLOW_UPS.md) with the finding, whether
Kaya can reach it, what limits it, the decision and date, and what will trigger another
review. Accepting a risk in an earlier release does not carry it into the next one.

The release workflow must validate these properties from the checked-out release
commit. A local Compose file or manually edited artifact is not evidence that the
published release bundle is complete.

## Tags and artefacts

A release tag must correspond to the code and artefacts published for that version.

The application must not report a version that does not match the checked-out or packaged release.

## Security releases

Security fixes should minimise disclosure before a patched release is available.

Release notes should explain impact and required user action without publishing unnecessary exploitation guidance.

## Mandatory completion standard for all Kaya development work

Do not consider a task complete merely because the requested feature works or the automated tests pass.

Kaya uses GitHub CodeQL and security checks as part of the Dev → Main promotion process. We are currently seeing too many issues discovered only at that stage.

Your responsibility is to catch these problems before handing the work back.

Before declaring any task complete

You must:

Review the complete diff for the work you have performed.
Run all relevant:
unit tests
integration tests
linting
formatting checks
type checking
security/static-analysis tooling already available in the repository
Examine every changed security boundary for CodeQL-style vulnerabilities.

This includes, where relevant:

SQL/query construction
command execution and subprocess use
shell injection
path traversal
arbitrary file access
unsafe archive/file extraction
SSRF
unsafe URL handling or redirects
XSS / unsafe HTML generation
template injection
untrusted input reaching sensitive APIs
authentication and authorisation bypasses
CSRF
insecure session/token handling
secret exposure
passwords/tokens appearing in logs
weak or inappropriate cryptography
insecure randomness
unsafe deserialisation
overly permissive CORS or network access
filesystem permissions
race conditions affecting security-sensitive operations
exception messages leaking sensitive information

Review both backend and frontend code.

CodeQL

Where the repository provides a practical way to run CodeQL or equivalent analysis locally, run it.

If CodeQL itself cannot reasonably be executed in the development environment, that is not a reason to ignore this requirement.

Perform a manual security/data-flow review of the changed code before handing the task back.

Pay particular attention to:

source → transformation → sink

Do not only inspect the line likely to be flagged. Trace where the data originates, how it is validated, and where it ultimately reaches a sensitive operation.

Do not suppress findings to get a green build

Never:

add CodeQL suppression comments merely to make the alert disappear
weaken validation
disable a security check
exclude files from analysis
catch and ignore exceptions hiding the underlying problem

unless there is a genuine, documented false positive and the reasoning is clearly explained.

Fix the underlying issue instead.

Existing security controls

Do not weaken existing Kaya security behaviour while implementing unrelated work.

This particularly applies to:

Remote Manager trust controls
RDP certificate verification
SSH host identity verification
authentication
authorisation
CSRF
rate limiting
encryption
session management
audit logging
secure uploads
secret handling
Final response

Before saying the task is complete, report:

what changed
tests/checks run
whether they passed
security-sensitive areas reviewed
any CodeQL/static-analysis checks run
any remaining concern or limitation

If you have not completed the security review, explicitly say the work is not yet ready for Dev → Main promotion.

The objective is that Dev → Main should confirm the quality of the work, not be the first point at which obvious CodeQL/security problems are discovered.
