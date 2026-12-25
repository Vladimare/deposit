# Agent instructions

Preserve existing project requirements, tests, deployment and security constraints.
This section adds a PR-scope convention; it does not authorize unrelated changes.

## Pull request scope and stop rule

- One pull request delivers one independently reviewable and mergeable outcome.
  Before implementation, record the problem, exact baseline, intended scope,
  non-goals, acceptance criteria, required checks, and stopping condition in
  the task. Split larger milestones into independently safe, testable PRs
  with explicit dependency order. Keep unaccepted capabilities gated.
- Treat more than 1,000 changed lines (additions plus deletions) or more than
  15 changed files relative to the target branch as a scope-review trigger,
  not a target. Consider the projected size before coding; check actual size
  during implementation and before opening or updating a PR. If either
  threshold would be exceeded, stop expanding scope, report the full diff
  size and propose a safe split. Continue above a threshold only with
  explicit owner approval for that PR and a written justification. Do not
  hide generated files, tests, formatting, or evidence to evade the trigger.
- Freeze acceptance criteria and non-goals before implementation. Address
  defects that violate those criteria or block safe integration in the same
  PR. Record independent improvements, refactors and newly proposed features
  as follow-up tasks, rather than silently extending the current PR. If a
  necessary change cannot fit safely within scope, obtain an owner decision
  on a split or exception before proceeding.
- Once the agreed implementation and required checks are complete, stop
  adding work and hand off the exact head for independent acceptance. Review
  changed code and previously identified blockers incrementally; do not
  duplicate review of an unchanged head without a concrete reason. Run
  required final checks and the appropriate independent acceptance review on
  the final head. Never weaken required architecture, safety, security,
  conformance, scientific-integrity or experiment-authorization gates to meet
  the size budget; never split inseparable changes into unsafe merges.
- This rule applies to new PRs after adoption. Existing PRs retain their
  approved scope and acceptance gates; do not rewrite or split them
  retroactively solely to fit the thresholds.
