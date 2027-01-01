# Kaya Engineering Standards

**Status:** Active  
**Version:** 1.1  
**Owner:** Kaya maintainers  
**Applies to:** All code, tests, migrations, templates, static assets, documentation, deployment files and automation in the Kaya repository

## 1. Purpose

This document is the authoritative engineering standard for Kaya. It defines the minimum expectations for architecture, implementation, security, testing, documentation, user experience and operational reliability.

The objective is not to make Kaya unnecessarily complex. The objective is to keep the product understandable, dependable and safe as it grows.

**Kaya must be easy to install, use, upgrade and maintain.** Simplicity, usability and
maintainability are fundamental requirements for every change, on the same level as security
and data protection. Section 5.2 says how to apply them.

These standards apply equally to code written manually and code produced with AI assistance.

## 2. Source of truth

This document is the primary source of truth for engineering decisions in Kaya.

Where current implementation differs from this standard:

1. Do not assume the current implementation is correct merely because it exists.
2. Do not rewrite working code solely to make it look different.
3. Follow the documented standard for new work.
4. Improve legacy code incrementally when the affected area is already being changed.
5. Record a deliberate exception when immediate alignment would create disproportionate risk.

An exception must identify:

- the requirement being excepted;
- the affected files or subsystem;
- why compliance is not currently practical;
- the risk introduced;
- the intended remediation or review condition.

## 3. Living document

The standards must evolve with Kaya.

A contributor must review this documentation whenever a change:

- introduces or changes an architectural pattern;
- adds a shared service, middleware component or infrastructure dependency;
- changes authentication, authorisation, encryption or session behaviour;
- changes database structure, migration practice or data retention;
- creates a new UI component or interaction pattern;
- changes background processing, monitoring or scheduling;
- alters Docker, reverse-proxy or deployment requirements;
- changes testing, release or contribution expectations.

When any of these conditions apply, the relevant document must be updated in the same change. “Documentation to follow” is not an acceptable completion state for merged work.

## 4. Kaya's current technical foundation

Kaya is a server-rendered Python web application built around:

- FastAPI and Starlette for HTTP routing and middleware;
- Jinja2 for server-rendered interfaces;
- SQLAlchemy for persistence;
- Pydantic settings for configuration;
- signed cookie-backed sessions;
- Argon2 password hashing;
- optional OIDC authentication;
- application-level services for domain behaviour;
- background monitoring loops for operational modules;
- Docker as the primary deployment model.

These choices are not immutable, but replacements require a clear benefit, migration plan, compatibility assessment and Architecture Decision Record.

## 5. Core engineering requirements

### 5.1 Consistency

New work must follow the established, documented Kaya pattern for the same kind of problem.

A contributor must search for an existing implementation before creating a new helper, service, component, permission check, status indicator or data-access pattern.

Similar features should behave similarly. Differences must be intentional and explainable.

### 5.2 Simplicity

Use the simplest design that safely meets the requirement. If two designs give the same
reliable result, choose the simpler one.

Before building, ask:

- Does Kaya, Docker Compose or another existing tool already do this?
- Can the user finish the task with one documented step and sensible defaults?
- Can the check happen automatically, instead of adding a question, setting or option?
- Will another maintainer understand it without the author's help?

Every new option, setting, service, dependency or file needs a real, current use. Kaya is an
infrastructure management application, not a container orchestration platform.

Avoid:

- speculative abstractions;
- unnecessary framework layers;
- generic systems built for hypothetical future requirements;
- complex inheritance where composition or a function is clearer;
- hidden behaviour triggered through unrelated side effects.

Simple does not mean careless. Validation, permissions, transactions, logging and tests are part of the simplest complete solution.

### 5.3 Separation of responsibilities

HTTP routes should coordinate requests and responses. They should not become the main location for reusable business rules.

Business logic should live in a service or clearly named domain helper when it:

- is reused;
- performs multi-step operations;
- owns security-sensitive decisions;
- coordinates transactions;
- calls external systems;
- requires focused tests independent of HTTP.

Templates display data. They must not implement permissions or business rules.

JavaScript enhances interaction. It must not be the only enforcement point for a rule.

### 5.4 Security by default

All external input is untrusted, including form fields, JSON, query parameters, cookies, headers, file names, uploaded files and responses from integrated systems.

Security-sensitive decisions must be enforced server-side.

No feature may:

- rely on a hidden button as authorisation;
- trust forwarded client headers without trusted-proxy controls;
- store plaintext passwords, access tokens, recovery secrets or encryption keys;
- expose stack traces or internal exception details to users;
- write secrets or sensitive payloads into logs or audit metadata;
- weaken an existing security control solely to make a feature easier to implement.

See [Security Standard](standards/SECURITY_STANDARD.md).

### 5.5 Backwards compatibility

Kaya is deployed into user-managed environments. Changes must account for existing databases, configuration, mounted volumes, reverse proxies and bookmarked routes.

Breaking changes require:

- explicit approval;
- a documented reason;
- an upgrade path;
- release notes;
- migration or compatibility handling where technically possible.

A database model change is not complete without migration handling.

### 5.6 Reliability

Long-running tasks, polling loops and external integration calls must fail predictably.

They must define:

- timeout behaviour;
- retry behaviour;
- cancellation and shutdown behaviour;
- logging;
- state after partial failure;
- protection against duplicate concurrent execution where relevant.

An external service being unavailable must not cause unrelated Kaya pages to fail.

### 5.7 Observable behaviour

Important state changes must be observable through appropriate logs, audit records, status indicators or health information.

Application logs and audit logs serve different purposes:

- application logs help operate and diagnose Kaya;
- audit logs record security and user-relevant actions.

Do not use one as an incomplete substitute for the other.

**Long-running operations.** Anything in Kaya that can take more than a few seconds, in the web
interface or in a script, must show the user that it is working:

- say what is starting before it starts, and name the stage in multi-stage work;
- show at least every 15 seconds that it is still running, for example with the elapsed time;
- tell apart work in progress, success and failure, in words and not only by colour;
- say when the user must wait, and when it is safe to stop;
- finish with a short summary of the result, and what to do next if it failed;
- never show an invented percentage, or any secret.

Script output must be plain lines that also read well in a log file.

### 5.8 Data integrity

Database writes that form one logical operation must be transactional.

A partially completed action must not leave records in a misleading or insecure state.

Destructive actions require explicit validation and appropriate confirmation in the UI.

### 5.9 User experience

New screens must feel like part of Kaya.

They must:

- use existing layout and component conventions;
- work in light and dark themes;
- remain usable on supported mobile widths;
- clearly communicate loading, empty, warning, error and success states;
- avoid exposing implementation language to ordinary users;
- meet the accessibility standard.

### 5.10 Performance

Performance must be considered before a change is merged.

Routes must avoid obvious query multiplication, unbounded result sets and blocking external calls without timeouts.

Monitoring pages must not increase polling frequency merely to appear more responsive without measuring server and browser cost.

See [Performance Standard](standards/PERFORMANCE_STANDARD.md).

### 5.11 Platform principles

The owner set these principles for the whole platform on 1 January 2027.

1. **Standalone first.** Kaya's core work, such as managing networks, addresses and devices, must
   be possible without any third-party service.
2. **Integrations are optional.** Pi-hole and similar services add evidence or automation. Kaya
   must work when one is missing, turned off or unavailable. Automation that the owner approved,
   such as Pi-hole and DHCP automation, stays supported.
3. **Each kind of record has one owner.** VLAN/IP Manager is the authority on IP addresses. Other
   modules link to its records, and never keep a rival copy. See
   [data ownership](architecture/MODULE_ARCHITECTURE.md#data-ownership).
4. **Observations are not managed records.** What Kaya discovers is stored and shown separately.
   Discovery must never silently change an authoritative record. Say what the evidence shows, and
   never present activity as identity.
5. **Backward compatible.** Existing installations keep their data, settings and ways of working.
   New behaviour that sends traffic or changes records starts turned off.
6. **Simple to deploy.** Prefer the existing containers and privileges. A new container, privilege or
   dependency needs the owner's approval.
7. **Outbound network activity is controlled.** Kaya contacts only what the feature needs and an
   administrator allowed. Limit its targets, rate and duration, audit its start, and explain what
   it can disclose.

## 6. Repository and dependency rules

Dependencies must be pinned or managed through the repository's approved dependency mechanism.

A new dependency must have:

- a clear need;
- an acceptable licence;
- active maintenance;
- a security review proportionate to its role;
- no simpler existing equivalent already present in Kaya.

Do not add a package to avoid writing a small, well-tested standard-library function.

Generated files, credentials, local databases, uploaded content and runtime secrets must not be committed.

## 7. Change discipline

Before editing, a contributor must:

1. Identify the affected routes, services, models, templates, scripts and tests.
2. Read the relevant engineering documents.
3. Inspect existing patterns for equivalent behaviour.
4. identify security, data and compatibility implications.
5. Keep the change scoped to the requirement.

While editing:

- avoid unrelated formatting churn;
- avoid opportunistic rewrites that obscure the functional change;
- preserve public behaviour unless change is intended;
- update tests alongside implementation;
- update documentation where required.

For user-facing UI changes, follow the authenticated-browser visual acceptance
requirements in [UI Design Standard](standards/UI_DESIGN_STANDARD.md). A
successful template build, clean JavaScript console and lack of horizontal
overflow are useful checks but are not visual-quality evidence by themselves.

After editing:

- run the relevant test suite;
- inspect the change for secret exposure;
- check permission boundaries;
- check both themes for UI changes;
- check responsive behaviour for UI changes;
- confirm migrations and startup behaviour for data changes;
- review logs and audit output for sensitive data.

**Development is separate from release.** Work on a feature doesn't wait for an unrelated release,
and has no target version unless the owner sets one. See the
[Git and release standard](standards/GIT_AND_RELEASE_STANDARD.md#feature-development-and-release-management).

## 8. Architecture decisions

A new Architecture Decision Record is required when a change:

- adds or replaces a major framework or datastore;
- changes authentication or session architecture;
- changes the meaning of global roles or module access;
- adds a new form of encryption or key management;
- introduces a new process, agent or network trust boundary;
- changes the supported deployment architecture;
- establishes a pattern expected to be reused across modules;
- deliberately deviates from these standards.

ADRs record context, decision and consequences. They are not used for routine implementation detail.

## 9. AI-assisted development

AI coding assistants, including Codex, must be treated as contributors, not authorities.

Before making a change, an AI assistant must:

- read this document and relevant specialist standards;
- inspect the existing implementation;
- identify reusable components and services;
- inspect tests that describe current behaviour;
- state material assumptions in its implementation notes.

An AI assistant must not:

- invent repository structures without checking the repository;
- claim tests passed unless they were run;
- silently replace established patterns;
- weaken validation, authorisation or security controls;
- delete or regenerate large files to make a small change;
- create migrations that discard user data without explicit instruction;
- mark placeholder documentation as complete;
- leave TODO-only implementations where completed work was requested.

When a requested change conflicts with these standards, the assistant must identify the conflict and choose the safest standards-compliant implementation unless explicitly directed otherwise.

## 10. Contextual onboarding and guided empty states

Kaya is intended for operators who may be new to the platform. User-facing
modules must provide contextual onboarding when configuration is incomplete or
no records exist. Guidance must explain purpose, prerequisites, configuration,
verification and troubleshooting, and must use the shared guided empty-state
component and canonical repository guides where applicable.

Onboarding must be driven by actual configuration and operational state. It
must not mistake an outage, stale collector or filtered result for a new
installation. Existing operational views, permissions, layouts, sessions,
wallboards and HA behaviour must remain intact. Configuration actions remain
server-authorised; onboarding never enables monitoring, discovery, listeners,
integrations or external exposure automatically. Guidance must not add
expensive queries, polling or fabricated operational data.

Unknown or loading configuration states must never be treated as empty or
unconfigured states. Shared onboarding components must receive an established
initial state from the server-rendered page context where available and must
not flash during initial rendering. Background refreshes preserve an
established configured, disabled, unhealthy or failed state; only a confirmed
configuration change may alter onboarding visibility. UI acceptance testing
must inspect intermediate loading states as well as the final interface, and
user-facing components must avoid unnecessary layout shifts.

## 11. Documentation impact assessment

Every change must assess its effect on user guides, onboarding, engineering
standards, configuration instructions, deployment instructions and
troubleshooting. Required documentation and guide-link changes are part of the
same task and must be validated before completion. If no documentation change
is required, record why in the implementation report or pull request.

New or materially changed user-facing functionality must include applicable
purpose, prerequisites, permissions, setup, verification, security,
troubleshooting and limitations guidance. Repository guide paths used by the
application are part of the user-facing interface and should remain stable.

## 12. Definition of done

A change is complete only when all applicable items are true:

- The requirement is implemented fully.
- Failure and edge cases are handled.
- Server-side validation and permissions are enforced.
- Data changes include safe migration handling.
- Relevant automated tests exist and pass.
- Existing relevant tests still pass.
- Logging and auditing are appropriate and redact sensitive data.
- UI behaviour works in light mode, dark mode and supported responsive layouts.
- Affected interfaces have been validated in an authenticated browser with
  rendered screenshots visually inspected; all shared-component consumers and
  applicable configured/unconfigured states have been covered, or the gaps
  and reason are explicitly reported.
- The acceptance evidence begins at the normal authenticated landing page and
  follows genuine user journeys through the feature's intended menus and
  controls. Every displayed navigation link reaches an implemented destination;
  direct URL checks are supplementary and cannot replace menu-driven testing.
  Relevant permission, enabled, disabled, unconfigured and error states and
  complete workflows are covered. A feature that is not discoverable or
  accessible through its intended user interface fails acceptance.
- Central CSS has been compiled and generated output has been checked for
  reproducibility.
- Accessibility has been considered and tested proportionately.
- Performance and external-call timeouts have been considered.
- Documentation impact has been assessed and relevant guides are updated.
- Contextual onboarding and guided empty states are added or reviewed where applicable.
- In-application guide links resolve to the canonical repository documentation.
- User-facing instructions have been checked against actual behaviour.
- An ADR is included when required.
- No credentials, tokens, personal data or local runtime artefacts are committed.
- The implementation notes describe significant risks, limitations and verification performed.

## 13. Governance

Maintainers approve changes to normative standards.

Standards changes should make requirements clearer or safer. They must not be used to retroactively justify an isolated implementation without considering the wider project.

The version at the top of this document should change when its meaning changes:

- patch: clarification without changing requirements;
- minor: new or materially expanded requirement;
- major: incompatible change to the governing engineering model.
