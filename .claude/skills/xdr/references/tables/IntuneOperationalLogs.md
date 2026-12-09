# IntuneOperationalLogs

Intune diagnostic-settings category `OperationalLogs` → Log Analytics. Sentinel-native; also in Defender AH. Event stream (not snapshot). Use for: enrollment success/failure, Autopilot ESP progress, "Autopilot re-enrollment of a serial", "why is device noncompliant (which setting)".

Companions: [[IntuneDevices]] (state), [[IntuneAuditLogs]] (admin actions).

## Schema

`TenantId`, `SourceSystem` (`Microsoft Intune`), `TimeGenerated`, `OperationName`, `Category` (`OperationalLogs`), `Properties` (**string-encoded JSON** — `parse_json(Properties)`; identical type in Defender and Sentinel), `Result` (`None`, `Success`, `Fail`), `Type`.

`OperationName` values (30d): `ESPEnrollment` (Result `None`, highest volume), `Compliance` (`None`), `Enrollment` (`Success`/`Fail`). Prefilter with `OperationName ==` before `parse_json` (cheap); `Properties has "<serial>"` also works as a bloom-filter prefilter.

## Properties by OperationName

**Key-name casing differs between operations** — `Enrollment` uses `AADDeviceId`/`IntuneDeviceId`; `ESPEnrollment` uses `AadDeviceId`/`DeviceId`; `Compliance` uses `IntuneDeviceId`. Use `coalesce(p.AADDeviceId, p.AadDeviceId)` / `coalesce(p.IntuneDeviceId, p.DeviceId)`.

- **Enrollment**: `AADDeviceId`, `IntuneDeviceId`, `IntuneUserId`, `EnrollmentTimeUTC`, `EnrollmentType` (e.g. `WindowsAzureADJoin`, `WindowsAzureADJoinUsingDeviceAuth`, `WindowsAutoEnrollment`, `Unknown`), `OsVersion`, `Os`, `FailureReason`, `FailureCategory` (`Not Applicable` on success; e.g. `DeviceNotSupported`, `Unknown`), `ScenarioName`, `ScaleUnit`. `Result == "Fail"` rows are common (retries).
- **ESPEnrollment** (Autopilot Enrollment Status Page telemetry): `AadDeviceId`, `DeviceId`, `UserId`, `ZtdDeviceSerialNumber` (hardware serial — the join key to `IntuneDevices.SerialNumber`), `IsAutopilot`, `EnrollmentType`, `EnrollmentTypeMessage`, `Stage` (e.g. `EspSlaIsDeviceSyncDone`, `EspSlaIsUserSyncDone`, `SideCarWin32AppInstallState`), `Scope` (e.g. `EspDeviceSyncStarted/Ended`, `EspUserSyncEnded`, `EspAppInstall`, `DeviceEnrollmentSuccess`, `DeviceEspE2E`), `Status` (`In Progress`, `Success`, `Completed`, often blank), `Version` (OS build), `ESPPolicyName`, `ErrorCode`, `FailureMessage`, start/end timestamps (`EnrollmentStartTime`, `DeviceEspStartTime`, …), `DidUserReachDesktop`.
  - `EnrollmentTypeMessage` examples: `AutoPilotAzureDomainJoinedUsingDeviceAuthWithProfile` (self-deploying: device auth, no user), `…UsingDeviceAuthWithWhiteGlove` (pre-provisioning), `AutoPilotAzureDomainJoinedWithProfile` / `…WithoutProfile` (user-driven).
  - `Scope == "DeviceEnrollmentSuccess"` / `Scope == "DeviceEspE2E"` rows mark completion — best "re-enrollment finished" signal.
- **Compliance**: `AlertType` (`Managed Device Not Compliant`), `AlertDisplayName`, `Description`, `IntuneDeviceId`, `DeviceHostName`, `DeviceNetBiosName`, `DeviceName` (= Intune `ManagedDeviceName`), `DeviceOperatingSystem`, `UserName`, `UPNSuffix`, `UserDisplayName`, `ScenarioName`, `StartTimeUtc`.
  - `Description` = failing settings separated by `$$`, each `Policy.Setting_IID_<guid>||…||SettingName||Operator value||actual||CSP path`. Or `<Policy>.RequireRemainContact||…Expected recent contact. Last contact: <ts>` for devices not checking in. Parse: `split(Description, "$$")`.

## Patterns

Re-enrollment / Autopilot history for a serial:
```kql
IntuneOperationalLogs
| where TimeGenerated > ago(90d) and OperationName == "ESPEnrollment" and Properties has "SERIAL123"
| extend p = parse_json(Properties)
| where tostring(p.ZtdDeviceSerialNumber) =~ "SERIAL123"
| project TimeGenerated, AadDeviceId = tostring(p.AadDeviceId), IntuneDeviceId = tostring(p.DeviceId),
          Msg = tostring(p.EnrollmentTypeMessage), Scope = tostring(p.Scope), Status = tostring(p.Status), OsBuild = tostring(p.Version)
| order by TimeGenerated asc
```
`Enrollment` rows carry no serial: link via `AADDeviceId` (= `IntuneDevices.ReferenceId`) or `IntuneDeviceId`.

Noncompliance reasons:
```kql
IntuneOperationalLogs
| where OperationName == "Compliance" and TimeGenerated > ago(7d)
| extend p = parse_json(Properties)
| mv-expand s = split(tostring(p.Description), "$$")
| summarize devices=dcount(tostring(p.IntuneDeviceId)) by Setting = tostring(split(tostring(s), "_IID_")[0])
```

## Gotchas

- Large/volatile: `ESPEnrollment` emits many rows per enrollment (one per stage/scope) — dedupe or filter `Scope`.
- `Compliance` rows repeat per evaluation for the same device — count distinct `IntuneDeviceId`.
- `Properties` in `get_schema` sample is truncated; full JSON is longer.
- `parse_json(Properties)` auto-converts ISO-looking strings inside the JSON to datetime (e.g. a date-only string becomes `…T00:00:00.0000000Z`); use `tostring()` if you need the original text.
- Learn (review-logs-using-azure-monitor): Operational logs are sent "immediately" (arrive in Azure Monitor within ~30 min typically), unlike the 24h-cadence IntuneDevices/IntuneDeviceComplianceOrg. Learn documents the table only as OperationName/Properties/Result strings; the Properties sub-keys above are observed, not documented. Pipeline may duplicate data — dedupe if counting.
- Related: [[IntuneDeviceComplianceOrg]] is the daily compliance *report* export; Compliance events here are per-evaluation alerts with failing-setting detail.
- Contains user names/hostnames — treat as PII in outputs.
