---
name: agent-bridge
description: Agent Bridge durably delivers messages and notifications to one exact native Codex, Claude Code or OpenCode session and reports honestly what is known. Use it to notify or message a specific session, not to run agents.
---

# Agent Bridge

## What it is

A local, durable message service for coding-agent sessions. A producer (an agent
tool, CLI or background worker) publishes an event addressed to one exact native
session; Bridge keeps it in custody in SQLite, delivers it through the host's own
native path and records what is actually known about the outcome.

## What it lets an agent do

- Send a message or notification to an exact session, addressed by host, harness,
  native store and session — never by working directory or "latest chat".
- Choose a delivery mode: inject into an active session via its hook, queue a
  message for an idle one, or let Bridge choose; both requested and effective
  modes are recorded.
- Rely on honest evidence: a receipt proves custody only; native acceptance, hook
  emission and application processing are separate facts.
- For operators: review incidents, retry, dispose or waive with an audit trail,
  pause and resume, and receive outbound-only Telegram notices.
- For new producers: use the protocol and a small synchronous SDK without adding
  producer-specific code to Bridge.

## Problems it solves

- Completion and progress notices reach the right session instead of being lost
  or polled for.
- A dead, unknown, permission-waiting or unqualified recipient becomes a visible
  hold with a reason, not a silent drop.
- An uncertain delivery is retained for a manual decision and never repeated
  automatically, which avoids duplicate effects.

## Boundaries

- Bridge delivers; it does not start, resume or supervise agents (Agent Run) or
  own group state (Agent Pool, which relies on Bridge for identity and delivery).
- Custody is not proof of native delivery. Support is per exact build and route;
  see its qualification matrix.
- It does not keep project memory; Bridge messages are outside Agent Memory's
  sources.

## How to reach it

A restricted root MCP and the `bridge` operator CLI over a local daemon. Live
details live in the MCP tool descriptions, the project's docs (architecture,
producer integration, qualification) and agent-memory notes.
