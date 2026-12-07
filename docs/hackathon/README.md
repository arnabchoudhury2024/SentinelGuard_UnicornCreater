# SentinelGuard Hackathon Handoff

This folder is a self-contained handoff for explaining SentinelGuard's current security flow and the proposed pre-agent isolation architecture.

For a codebase-first tour, start with the [reviewer guide](../reviewer-guide.md). It maps the implemented behavior to the source files and describes how to run and verify the project.

## Files

- [Architecture overview](./architecture.md) — system boundaries, current implementation, target design, and the role of the enforcement gateway.
- [Demo walkthrough](./demo-walkthrough.md) — presentation narrative and repeatable scenarios.

The current MVP has request screening and policy enforcement before protected tool execution. It does not yet have a separate, isolated screening service that guarantees all content is screened before any model sees it. The docs call this out explicitly.

## Suggested presentation summary

> SentinelGuard places a policy enforcement boundary between untrusted requests and agent capabilities. It screens and flags suspicious requests early, blocks or quarantines them before protected actions, constrains approved work to typed capabilities, and re-checks every tool call. The model may help classify risk, but it never grants permission.
