# IntuneDeviceComplianceOrg

Intune diagnostic-settings log `DeviceComplianceOrg` → Log Analytics (Sentinel-native; also Defender AH). Daily device-compliance **report** snapshot, one row per device (same 24h export cadence/duplicate caveats as [[IntuneDevices]]; Learn: review-logs-using-azure-monitor). Much slimmer than IntuneDevices — prefer `IntuneDevices` unless you need `DeviceHealthThreatLevel` / `RetireAfterDatetime` / `ManagementAgents`.

## Columns (all strings; `TimeGenerated` datetime)

`DeviceId` (= `IntuneDevices.DeviceId`, Intune ID — verified 1:1 match), `DeviceName`, `SerialNumber`, `IMEI`, `UPN`, `UserEmail`, `UserName`, `UserId`, `ComplianceState`, `DeviceHealthThreatLevel`, `DeviceType`, `OS`, `OSDescription`, `OSVersion`, `OwnerType`, `ManagementAgents`, `LastContact`, `InGracePeriodUntil`, `RetireAfterDatetime`, `Result`.

- `ComplianceState`: `Compliant`, `Not compliant`, `Not evaluated` (lowercase-different from IntuneDevices `Noncompliant`/`Not Evaluated` — don't share filters).
- `DeviceHealthThreatLevel`: `Secured`, `Unknown`.
- `OwnerType`: `Company`, `Personal`, `Unknown` (IntuneDevices uses `Corporate`).
- `DeviceType`/`ManagementAgents` are numeric codes as strings (observed DeviceType `1`=Windows, `11`=Android device administrator, `22`=Linux; ManagementAgents `2`/`514`/`1024` — mapping not verified).
- Like IntuneDevices, export writes a summary row (`Result == "Completed"`, empty `DeviceId`); device rows `Result == "None"`. Filter `isnotempty(DeviceId)`.
- No `ReferenceId` (Entra device ID) column — join to Entra via `IntuneDevices.ReferenceId`.
- `LastContact` is **stored** as US `M/d/yyyy h:mm:ss AM/PM` text (verified via `run_sentinel_query` + `strcat("'",col)`, so this is not a Graph rendering artifact), unlike IntuneDevices' ISO strings. `todatetime()` parses it month-first, as UTC (verified: `6/25/2026 7:31:34 AM` → `2026-06-25T07:31:34Z`).
