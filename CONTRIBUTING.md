# Contributing to SentinelTrace

Thank you for your interest in contributing!

## Guidelines

1. Keep the core runtime **zero-dependency** (Node.js standard library only) so the tool remains easy to audit.
2. All new capability or header rules must include **evidence citations** and **unit tests** in `tests/`.
3. Never include live exploit payloads or unredacted secrets in test fixtures—use synthetic/dummy values only.
4. Run `npm test` before submitting a pull request.
