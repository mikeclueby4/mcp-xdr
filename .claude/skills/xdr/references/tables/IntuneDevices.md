# IntuneDevices

Intune diagnostic-settings export (log category `IntuneDevices`; rows carry `OperationName == "Devices"`) → Log Analytics. Sentinel-native; also visible in Defender AH via `run_hunting_query` (same schema, same types). Use for: "stolen/lost device", "wipe status", "Autopilot re-enrollment", "is this serial still managed", "stale/never-checked-in Intune devices", Intune-side compliance/encryption inventory.

Companions: [[IntuneAuditLogs]] (who issued wipe/locate), [[IntuneOperationalLogs]] (enrollment/ESP/compliance events), `DeviceInfo` (Defender side).

## Shape

- **Daily full snapshot**: one row per managed device per day, `TimeGenerated` ~00:00-01:00 UTC (single export run). Not an event log — a device with no change still gets a row daily. Use `arg_max(TimeGenerated, *)` per `DeviceId` for current state.
- **Batch-summary rows**: each export also writes one row with `Result == "Completed"`, `DeviceId` empty, `Stats = {"RecordCount":N}`, `BatchId`. Device rows have `Result == "None"`. Filter `isnotempty(DeviceId)` (or `Result != "Completed"`) before counting devices.
- `OperationName` is always `Devices`.
- **Every column is string** except `GraphDeviceIsManaged` (bool), `StorageTotal`/`StorageFree` (long), `Stats` (dynamic). Dates (`LastContact`, `CreatedDate`, `InGracePeriodUntil`) are strings → `todatetime()`. Fractional-second precision varies per row (`...:41Z` vs `...:41.7332894`); `todatetime` handles both. Stored values are ISO; Defender AH (Graph) re-renders ISO-like string cells (e.g. `LastContact`, `CreatedDate`, `InGracePeriodUntil`) as `MM/dd/yyyy HH:mm:ss`; use `todatetime()` or `run_sentinel_query` — see kql-facts.md.
- **Export cadence (Learn)**: Intune exports this table once per 24h, at an unguaranteed time within each 24h window (delivery up to 48h); consume on a schedule tolerant of variable timing. Pipeline "might duplicate up to 100% of the data published in a 24-hour period" → dedupe with `arg_max(TimeGenerated, *) by DeviceId` / `distinct`. Source: https://learn.microsoft.com/mem/intune/fundamentals/review-logs-using-azure-monitor (diagnostic settings category `IntuneDevices`).
- Sentinel `getschema` and Defender types are identical.

## Key columns

| Column | Notes |
|---|---|
| `DeviceId` | **Intune** managed-device ID. Changes on every re-enrollment. |
| `ReferenceId` | **Entra (AAD) device ID** (docs: "The AAD Device ID"). Join to `DeviceInfo.AadDeviceId`, `SigninLogs.DeviceDetail.deviceId`, `IntuneOperationalLogs` `AadDeviceId`/`AADDeviceId`, wipe audit `AzureADDeviceId`. |
| `SerialNumber` | Stable across OS reinstall/re-enrollment. Empty on some device types (e.g. Linux, some Android) — always `isnotempty()` before grouping. |
| `UPN`/`UserEmail`/`UserName` | Often blank on shared / self-deploying / Autopilot pre-provisioned devices. |
| `PrimaryUser` | Intune user object ID (not UPN). `00000000-0000-0000-0000-000000000000` or empty = no primary user. |
| `LastContact` | Last Intune check-in. `0001-01-01T00:00:00…` (with `OSVersion` `0.0.0.0`) = enrolled, never checked in. |
| `CreatedDate` | Intune record creation = enrollment time of *this* `DeviceId`. |
| `ManagedDeviceName` | Default pattern `<userOrGuid>_<OS>_<M/d/yyyy>_<h:mm AM/PM>` → encodes enrollment date; `DeviceName` is the hostname (can differ). |
| `DeviceState` | Seen: `Managed`, `WipeFailed`. No wipe-pending/retire-pending value observed, and Learn does not document this column's enum. Pending wipe/retire is visible only in portal Devices > Monitor > Device actions / Graph. |
| `CompliantState` | `Compliant`, `Noncompliant`, `Not Evaluated` (+ blank on summary rows). |
| `EncryptionStatusString` | `"True"`/`"False"`/blank (strings). |
| `JoinType` | `Azure AD joined`, `Hybrid Azure AD joined`, `Azure AD registered`, `Unknown`. |
| `ManagedBy` | `Intune`, `MDE` (Defender-for-Endpoint-managed security settings devices), blank. |
| `Ownership` | `Corporate`, `Personal`, `Unknown`. |
| `OS` | e.g. `Windows`, `Linux`, `Android (Device Administrator)`. |
| `InGracePeriodUntil` | Compliance grace end; `9999-12-31T23:59:59…` = none. |

## Re-enrollment behaviour

- Each Autopilot (or manual) re-enrollment after OS reinstall creates a **new Intune `DeviceId`** (new `CreatedDate`, new `ManagedDeviceName` date) while `ReferenceId` and `SerialNumber` are typically unchanged. Old `DeviceId` rows keep appearing daily as `DeviceState == "Managed"` until deleted/cleaned up → one serial can have many concurrent "managed" records. In some tenants a serial shows dozens of `DeviceId`s over 90d.
- So: *always key by `SerialNumber` or `ReferenceId`, not `DeviceId`*, for "this physical machine". Pick the newest `CreatedDate` for the live record.
- Learn: Autopilot Reset (local/remote) *keeps* Entra device identity and Intune enrollment (no new `DeviceId`); remote reset clears primary user/owner (→ blank/zero `PrimaryUser`). A full wipe/OS reinstall followed by Autopilot re-enrolls. Self-deploying mode: Learn (autopilot/self-deploying) says a device "can't automatically re-enroll" after initial self-deploying deployment until its Intune record is deleted. **Do not rely on that as a theft control.** Observed counter-example: after a clean OS reinstall, a self-deploying device re-enrolled twice within ~3h with no Intune `Delete ManagedDevice` audit event. Each attempt produced Entra `Register device` ("Pre-created device successfully registered", `Device Profile: ExampleProfileName`, which is the Autopilot profile name, not the mode), `EnrollmentTypeMessage = AutoPilotAzureDomainJoinedUsingDeviceAuthWithProfile` (the self-deploying signature), a new Intune `DeviceId`, and `Create ClientCertificate`. The prior records stayed `Managed`. To stop a lost or stolen unit from self-deploying, deregister it from Autopilot (Learn order: delete from Intune first, then deregister; don't manually delete the Entra object).
- Defender `DeviceInfo` mirrors this: new `DeviceId` per reinstall, same `AadDeviceId`; `LoggedOnUsers` shows `defaultuser0` during OOBE.

## Track a device by serial across re-enrollments

```kql
let sn = "SERIAL123";
IntuneDevices
| where TimeGenerated > ago(90d) and SerialNumber =~ sn
| summarize arg_max(TimeGenerated, DeviceState, CompliantState, LastContact, UPN, OSVersion), FirstSeen=min(TimeGenerated)
    by DeviceId, ReferenceId, CreatedDate
| extend Created=todatetime(CreatedDate), LastContact=todatetime(LastContact)
| project DeviceId, ReferenceId, Created, FirstSeen, LastSeen=TimeGenerated, LastContact, DeviceState, CompliantState, UPN, OSVersion
| order by Created desc
```

Group by the raw `CreatedDate` string only if precision is stable; otherwise `by DeviceId, ReferenceId` and take `min/max(todatetime(CreatedDate))` (the same device can appear with `…Z` vs `…:41.7332894` string variants, producing duplicate groups as in the query above).

Wipe status for the same serial: join `IntuneAuditLogs` where `TargetObjectIds[0] == DeviceId`, see [[IntuneAuditLogs]]. Pair with re-enrollment evidence from `IntuneOperationalLogs` (`Enrollment` rows, `ZtdDeviceSerialNumber` in `ESPEnrollment`).

## Gotchas

- `DeviceState == "WipeFailed"` = a wipe was issued and failed; absence of it does not prove a wipe didn't happen (a successful wipe followed by re-enrollment creates a new `DeviceId`; the old record may be deleted → rows stop).
- Deleted devices stop appearing (no tombstone row observed; Learn does not document this); detect via `IntuneAuditLogs` `Delete ManagedDevice`. Learn: delete on an MDM device hides it immediately and initiates a Retire. Wipe/Retire on an offline device stays Pending until it checks in (Learn: troubleshoot-device-actions); an offline-forever device keeps appearing `Managed` here.
- Remote-action **completion** (wipe executed, locate result) is not in any exported table; only portal Devices > Monitor > Device actions (180 days) / Graph device action results.
- Snapshot lag: `LastContact` is as of export (~midnight UTC) — for same-day activity use `IntuneOperationalLogs`/`DeviceInfo`.
- Stale `Noncompliant` devices are dominated by `RequireRemainContact` (no check-in) — see `IntuneOperationalLogs` Compliance rows for failing settings.
