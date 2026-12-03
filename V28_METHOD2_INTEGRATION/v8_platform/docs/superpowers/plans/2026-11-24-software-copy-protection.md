# Software Copy Protection Implementation Plan

> For agentic workers: use test-driven development and review each component before integration.

**Goal:** Add executable device-bound software licensing, RFF-assisted join authentication, operation authorization and reproducible copy experiments to V28 without changing existing crypto or demonstration bytes.

**Architecture:** New signed-license and authorization components are independent of Person-A SKG and existing packet encryption. An opt-in waypoint runtime adapter checks authorization before the original receive/execute path. A separate simulation runner exports auditable management events and task results; no frontend changes or server startup are required.

**Tech Stack:** Python >=3.10, existing cryptography Ed25519, pytest, existing RffService and WaypointRuntime.

**Spec:** ../../软件防复制功能详细设计方案.md

## Global Constraints

- Work in the user-confirmed V28 directory on feature/software-copy-protection; keep existing untracked documents.
- Do not edit Person-A, application HMAC, encryption, SKG, pinned RFF or original waypoint source/data.
- Protected device keys are simulation objects excluded from copy/export; this is not physical hardware security.
- Untrusted declarations cannot enroll or replace trusted device keys; never use attack truth to grant/deny.
- Bind signed objects to purpose, experiment, device key, software, verifier and time; do not accept bearer session IDs.
- Bootstrap/auth management remains available before business authorization; require session plus proof at task entry.
- RFF observes the physical transmitter in the simulator and verifies direct-hop identity, not arbitrary multihop origin.

## Task 1 Signed Device License

- [x] Create software_license.py and tests/test_software_license.py.
- [x] Tests first: valid signed license; copying onto another device; edited license; unknown issuer/device; expiry/revocation; immutable trust registration.
- [x] Implement DeviceIdentity, LicenseAuthority and domain-separated signed envelopes with real Ed25519 verification.
- [x] Run `python -m pytest -q tests/test_software_license.py` and review scope.

## Task 2 Join Session and Operation Proof

- [x] Create software_authorization.py and tests/test_software_authorization.py.
- [x] Tests first: fresh authenticated challenge, correct/wrong proof, challenge expiry and replay, RFF mismatch/unavailable, request limits, signed result, scoped non-bearer session, operation duplicate/digest mismatch, revocation and expiry.
- [x] Implement a verifier with receiver-side RFF evidence; keep raw keys/attack labels out of messages/events.
- [x] Run `python -m pytest -q tests/test_software_license.py tests/test_software_authorization.py`.

## Task 3 Runtime Gate and Copy Experiments

- [x] Create software_copy_demo.py, tools/run_software_copy_demo.py and tests/test_software_copy_demo.py.
- [x] Tests first: a real waypoint executes only after authorization; missing/copied license, wrong identity and copied receipts never mutate task state; old runtime behavior remains available.
- [x] Add an opt-in runtime subclass, direct management exchange events with latency/loss/retries, isolated copies, lifecycle checks and independent result export.
- [x] Run CLI into a separate output directory; do not alter existing public data or frontend.

## Task 4 Regression and Documentation

- [x] Add runbook with exact commands, results/schema, simulation boundaries and unsupported cases.
- [x] Run all V28 pytest tests and Person-A suite, original offline100/method2/replay verifiers; compare protected tracked files/data with HEAD.
- [x] Review new authorization trust boundaries, correct security findings, and rerun focused tests.
- [x] Leave code on the local feature branch without publishing or committing personal documents.

## Decisions and Progress

- Approved: user requested implementation after reviewing the detailed design.
- Work in place on a new local feature branch, preserving the user-confirmed working directory and existing documents; no worktree was requested.
- Initial baseline attempt used D:/anaconda3/python.exe and failed collection because FastAPI was absent; create project-local .venv before recording baseline.
- Frontend remains unchanged; deliver a working backend simulation and exported results first.
- License, authorizer and opt-in runtime tests: 122 passed after adding boundary tests for verifier-key replacement, renewal, receiver permissions, packet-type bypass, cross-source and wrong-target operations.
- CLI generated 13 independently evaluated scenarios in runtime_datasets/software-copy-v1; every expected business accept/refuse outcome passed.
- Original API smoke tests: 19 passed outside the restricted environment. The initial full run had 757 passes and 122 setup errors solely from the shared system temporary directory permissions; rerun with a new project-local --basetemp. No original code was changed to address environment errors.
- Added signed AUTH_REPORT records on a zero-delay trusted simulation reporting bus; report final task outcomes, not just successful license checks. Local-only failed starts remain local until an operation is attempted.
- Final new-feature tests: 128 passed; Person-A upstream tests: 37 passed. Added reauthentication and controlled-version-reissue recovery checks.
- Delivery compatibility exception: tools/package_person_a_final.py gained exactly two rules: exclude .venv and map the new Chinese design filename to an ASCII archive path. No cryptographic source or original simulation policy changes. All three package-focused tests passed.
- Full-suite trial: 889 passed, 2 failed. One original model timing test exceeded its 80 ms wall-clock assertion while other work ran and passed in isolation; the other was the new design filename mapping, now fixed. Rerun full suite without overlapping test jobs; place --basetemp outside V28 because the original packaging test requires archive output outside its bundle.
- Reviewer delegation was unavailable after the worker usage limit; performed explicit boundary review and red/green regression tests locally instead.

## Final Verification 2026-11-24

- Full V28 suite: **893 passed, 1 warning in 190.25 s**, using the project .venv and `--basetemp D:/pycharm/wenjian/无人机/.test-runs/software-copy-final-20261124-d2` outside the bundle root. Warning is an upstream Starlette/httpx deprecation, not a test failure. No test was skipped or its threshold relaxed.
- New feature subset: **128 passed** (included in the 893), covering licensing, authorization, task gating, reporting and archive compatibility.
- Separate Person-A upstream suite: **37 passed**.
- `tools/run_software_copy_demo.py`: **13 scenarios, checks_passed=true**, exported separately to runtime_datasets/software-copy-v1.
- `tools/verify_waypoint_offline100.py`: **PASS**, original 100 records.
- `tools/verify_method2.py`: **PASS**, original 80 records.
- `tools/audit_replay_semantics.py`: **PASS**, original captured/replayed frame bytes unchanged.
- Tracked Person-A, original swarm_sim code, frontend and old static data match HEAD; only two existing packaging rules were added. `git -c core.whitespace=cr-at-eol diff --check` clean, preserving the packaging file's existing Windows CRLF line endings rather than normalizing the old file.
- Implementation and user documents remain local on feature/software-copy-protection. No commit, push, merge, frontend change or service startup.

## Publication Preparation 2026-12-03

- User requested publishing the software-copy-protection feature to the existing GitHub repository.
- Remote fetch confirmed origin/feature/v28-method2-integration is still 6d6fbaf, matching the feature base; no newer collaborator commits were found at preparation time.
- Fresh full V28 regression before publication: **893 passed, 1 upstream deprecation warning in 132.83 s**. No existing detection implementation or test threshold was changed.
- Publish only the three feature modules, CLI runner, four focused test files, feature design/runbook/plan, and the two packaging compatibility rules. Leave unrelated local documents, virtual environments and generated datasets untracked.
- Runbook now uses repository-relative setup paths and includes environment setup for collaborators.
- Target is the independent feature/software-copy-protection branch; do not force-push or change main. GitHub authentication must succeed before a remote upload can be confirmed.
