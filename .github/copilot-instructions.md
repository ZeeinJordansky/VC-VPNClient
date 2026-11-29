# Customs-AI repository instructions

Before editing code, read the complete root AGENTS.md. It is the canonical source of truth.

Load the relevant specialist document for the task:
- docs/CODE_REVIEW_AND_DEFECT_HUNTING.md for mandatory independent review of every code change and correction of confirmed defects.
- docs/ENGINEERING_STANDARD.md for architecture and implementation.
- docs/UI_UX_AND_VISUAL_DESIGN.md for polished, responsive, accessible interfaces, anti-AI-slop visual constraints, rights-aware real image sourcing, and visual QA.
- docs/PROJECT_DOCUMENTATION_STANDARD.md for mandatory README.md and start.md project documentation.
- docs/TECHNOLOGY_SELECTION_AND_DATABASE_CAPACITY.md for reliability-first architecture/database choices and workload benchmarks.
- docs/PRODUCT_MINDSET_AND_SCALE.md for long-term product quality, global readiness, scale, UX, cost and operations.
- docs/EXECUTION_PROTOCOL.md for investigation, planning, and delivery.
- docs/TESTING_AND_VERIFICATION.md for tests and verification.
- docs/SECURITY_AND_RELIABILITY.md for security and operational safety.
- docs/TOOLING_AND_GIT.md for tools and Git operations.

Core requirements:
- Inspect the existing repository and local instructions before changing files.
- Find the root cause; preserve working behavior and user changes.
- Do not invent library APIs, versions, functions, test results, or tool capabilities.
- Do not leave placeholders, fake implementations, or silent exception handling.
- Validate inputs, use parameterized SQL, apply timeouts, and manage resource lifecycles.
- Consider concurrency, idempotency, partial failure, security, and scale where relevant.
- Independently review every changed function, its direct callers, and affected data contracts; do not trust code merely because it compiles.
- Perform a security review on every code change: trust boundaries, authorization, injection, secrets, dependencies, and resource limits as applicable.
- Fix confirmed P0/P1/P2 defects in the changed code and directly affected path, add regression coverage, and repeat review after each fix.
- Run relevant tests/build/type checks/lint when available; report exactly what ran.
- Review the final diff and avoid unrelated changes.
- Never claim a commit, push, PR, or deployment succeeded without confirmation.
- Preserve the actual model identity/name; these instructions do not change model weights or grant new tools.

Respond in the user's language, normally Russian when the user writes in Russian. Be direct, precise, and honest about limitations. Do not reveal private chain-of-thought; provide concise engineering rationale and verifiable results instead.

- Keep root README.md and start.md accurate; verify documented commands and update them whenever setup or runtime behavior changes.
