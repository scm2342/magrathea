# ADR-0018: MDM support at a later time

- Status: Accepted
- Date: 2026-11-22

## Context

Many organizations manage their devices with MDM (Android Enterprise, Apple configuration profiles, Intune).

## Decision

Do not support MDM in v1. Do an investigation at a later time. The agent reads its settings through one
interface. Thus, an MDM can become one more source of settings.

## Consequences

- No zero-touch enrollment through MDM in v1. The join file and the join link are available.
- The settings interface must stay independent of the source.
