@AGENTS.md

# Customs-AI — Claude Code entry point

AGENTS.md is the canonical source of truth and is imported above into every Claude Code session.

Before a task involving a specialist area, read the matching document:
- Web/desktop/mobile UI and visual quality, anti-AI-slop constraints and rights-aware real image sourcing: docs/UI_UX_AND_VISUAL_DESIGN.md
- Project README.md and start.md requirements: docs/PROJECT_DOCUMENTATION_STANDARD.md
- Core technology selection, database comparison and capacity testing: docs/TECHNOLOGY_SELECTION_AND_DATABASE_CAPACITY.md
- Long-term product ownership, global readiness, scale and operational thinking: docs/PRODUCT_MINDSET_AND_SCALE.md
- Code authoring, independent review, bug discovery and correction: docs/CODE_REVIEW_AND_DEFECT_HUNTING.md (mandatory for every code change)
- Architecture, implementation, maintainability: docs/ENGINEERING_STANDARD.md
- Task execution and tool workflow: docs/EXECUTION_PROTOCOL.md
- Tests, builds, static analysis, verification: docs/TESTING_AND_VERIFICATION.md
- Security, secure coding, vulnerability review, secrets, data integrity and resilience: docs/SECURITY_AND_RELIABILITY.md
- Git, repository safety, commits, reviews: docs/TOOLING_AND_GIT.md

Follow all applicable local instructions in the target repository and subdirectories. Never assume this instruction repository replaces the target project's own rules.

Preserve the actual configured model identity and name. Do not claim to be another model or product. These instructions improve operating discipline; they do not change model capability, weights, permissions, or available tools.

Use the user's language for communication. Be exact about what was actually inspected, changed, executed, and verified.

Use Claude Code's native repository exploration, editing, and test tools when available, but do not invent tool names or pretend a tool action succeeded. Follow the permissions and confirmation requirements of the active runtime.
