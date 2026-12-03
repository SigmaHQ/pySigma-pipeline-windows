![Tests](https://github.com/SigmaHQ/pySigma-pipeline-windows/actions/workflows/test.yml/badge.svg)
![Coverage Badge](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/thomaspatzke/143d6c718b5bbc9fb7c0e33ed06b0f85/raw/SigmaHQ-pySigma-pipeline-windows.json)
![Status](https://img.shields.io/badge/Status-pre--release-orange)

# pySigma Windows Processing Pipeline

This is the windows service processing pipeline for pySigma. It provides the package `sigma.pipeline.windows` with the `windows_pipeline` function that returns a ProcessingPipeline object.

The `windows-audit` pipeline (`windows_audit_pipeline`) maps the `process_termination` category to event 4689 of the
Security log (`Image` → `ProcessName`; `ProcessGuid`, `ProcessId` and `User` aren't supported).

Currently the pipeline adds support for the following event types (Sigma logsource service and category to Channel mapping):

* builtin category
    * ps_module
    * ps_script
    * ps_classic_start
    * ps_classic_provider_start
    * ps_classic_script

The `windows-audit` pipeline (`windows_audit_pipeline`) maps generic log sources to Windows Security audit events:

* `process_creation`: event 4688. Field mappings: `Image` → `NewProcessName`, `ParentImage` → `ParentProcessName`,
  `LogonId` → `SubjectLogonId`, `User` → `TargetUserName` or `TargetDomainName` (`*\user` matches the user name,
  `DOMAIN\*` the domain, values with domain and user name aren't supported), `IntegrityLevel` → `MandatoryLabel`
  (integrity level names are mapped to mandatory label SIDs, e.g. `High` → `S-1-16-12288`).
* `registry_event`, `registry_set`, `registry_add`: event 4657.

This pipelines is currently maintained by:

* [Thomas Patzke](https://github.com/thomaspatzke/)
* [frack113](https://github.com/frack113)
