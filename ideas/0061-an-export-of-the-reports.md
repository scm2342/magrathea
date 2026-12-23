# IDEA-0061: An export of the reports of the devices to an outside system

- Status: New
- Date: 2026-12-23
- Related ADRs: ADR-0096 (the readers and the retention of each version), ADR-0023 (monitoring with Prometheus, logs
  and OpenTelemetry)

## Idea

The server nodes export the closed aggregate cells of plan 65 (and, with a setting of the version, the `identified`
values) through OTLP or a Prometheus endpoint, so that an organization can use its own dashboards.

## Reason

An organization with its own monitoring wants the data of the devices next to the data of the server nodes (plan 12).

## Notes

- An export leaves the network: the readers, the retention and the audit of plan 65 do not apply in the outside
  system. Thus the generated text of the version must name the export, and a version with an export is wider (the user
  accepts again).
- The aggregates without devices are the first candidate; `identified` values only with a separate decision.
