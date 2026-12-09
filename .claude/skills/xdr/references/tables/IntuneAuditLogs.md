# IntuneAuditLogs

Intune diagnostic-settings category `AuditLogs` → Log Analytics (distinct from Entra `AuditLogs`). Sentinel-native; also in Defender AH. Use for: "who issued wipe/locate/retire/sync", "stolen/lost device — what was done", admin/app config changes in Intune (apps, policies, roles, Autopilot identities).

Companions: [[IntuneDevices]] (execution state: `DeviceState`, `LastContact`), [[IntuneOperationalLogs]], Entra `AuditLogs` (device registration; see [[AuditLogs]]).

## Schema

`TenantId`, `SourceSystem`, `TimeGenerated`, `OperationName`, `Category` (`AuditLogs`), `ResultType` (`Success` observed), `ResultDescription` (usually `None`), `CorrelationId`, `Identity`, `Properties` (**string-encoded JSON**; same type in Defender and Sentinel), `Type`.

`OperationName` pattern: `<verb> <Entity>` — e.g. `wipe ManagedDevice`, `locateDevice ManagedDevice`, `syncDevice ManagedDevice`, `Delete ManagedDevice`, `Patch ManagedDevice`, `UpdateDevicePrimaryUsers ManagedDevice`, `initiateOnDemandProactiveRemediation ManagedDevice`, `Windows RemoteHelpSession`, `Create/Patch/Delete MobileApp[Assignment|Relationship]`, `Create ClientCertificate`, `Create/Patch/Delete DeviceAndAppManagementRoleAssignment`, `CreateImportedWindowsAutopilotDeviceIdentity …`, `DeleteWindowsAutopilotDeviceIdentity …`, `SyncWindowsAutopilotDevices …`, `Get DeviceConfiguration` (highest volume — filter it out). Enumerate with `summarize count() by OperationName`.

## Identity / actor

- `Identity` = actor UPN for interactive admins. For app/service actors it is the literal `See Actor details in properties` → use `Properties.Actor.ApplicationName` / `Actor.Application` (appId) instead. Always coalesce: `coalesce(tostring(p.Actor.UPN), Identity)`.
- `Properties.Actor`: `UPN`, `Name`, `ObjectId`, `ApplicationName`, `Application`, `ActorType`, `IsDelegatedAdmin`, `PartnerTenantId`, `UserPermissions` (huge array — never project it; `project-away`/extend only needed fields).
- Other `Properties` keys: `ActivityDate` (string, `M/d/yyyy h:mm:ss tt`), `ActivityType`, `ActivityResultStatus`, `AuditEventId`, `RelationId`, `Category` (int), `AdditionalDetails`, `TargetObjectIds` (array of Intune object IDs), `TargetDisplayNames`, `Targets[].{Name, ModifiedProperties[{Name,Old,New}]}`.
- **Enums (Learn: review-logs-using-azure-monitor "Audit log properties")**: `ActivityType` Create, Delete, Patch, Action, SetReference, RemoveReference, Get, Search (ints in the logs; observed 0=Create, 3=Action — mapping of other ints not verified); `ActorType` Unknown=0, ItPro, IW, System, Partner, Application, GuestUser (observed 5 = Application → index order 0..6); `ActivityResultStatus` Success=1; `Category` Other=0, Enrollment=1, Compliance=2, DeviceConfiguration=3, Device=4, Application=5, EBookManagement=6, ConditionalAccess=7, OnPremiseAccess=8, Role=9, SoftwareUpdates=10, DeviceSetupConfiguration=11, DeviceIntent=12, DeviceIntentSetting=13, DeviceSecurity=14, GroupPolicyAnalytics=15, AssignmentFilter=16, RemoteHelp=17, OrganizationalMessage=18, EndpointPrivilegeMgmt=19, DeviceInventory=20. Observed Category 4=Device, 5=Application matches. Table-level `Category` column is always `AuditLogs` (diagnostic category) — don't confuse with `Properties.Category`.
- Sent immediately (not 24h batched); may be duplicated by the export pipeline. Portal Initiated-By blank for a wipe/retire = device user used Company Portal (no audit row; see portal Device actions).

## Device actions (wipe, locate, ...)

- `TargetObjectIds[0]` = **Intune device ID** = `IntuneDevices.DeviceId` (not the Entra ID).
- `wipe ManagedDevice`: `TargetDisplayNames` is `["wipe"]` or `["protectedWipe"]` (both observed; protected wipe = Windows wipe that resists user interruption) — filter on `OperationName`, not `TargetDisplayNames`; `Targets[0].ModifiedProperties` contains `keepEnrollmentData` (`New`: True/False), `AzureADDeviceId` (= `IntuneDevices.ReferenceId`), `DeviceManagementAPIVersion`.
- `locateDevice ManagedDevice`: `ModifiedProperties` has only `DeviceManagementAPIVersion`; `AdditionalDetails` empty. **The location result is not logged in any Intune table** — portal/Graph device-action results only.
- `windowsDefenderScan ManagedDevice`: `AdditionalDetails` `Key = quickScanValue = True/False`. Others: `rebootNow`, `Patch ManagedDevice` (`TargetDisplayNames` = device name), `Delete ManagedDevice` (`TargetDisplayNames` = ManagedDeviceName). Device actions show `ActivityType=3`, `Category=4`, `ActivityResultStatus=1`.
- `Create ClientCertificate` (Identity `See Actor details in properties`) is emitted at each MDM enrollment; `TargetObjectIds` = cert thumbprint, `TargetDisplayNames` `["<null>"]` → re-enrollment signal.
- **An audit row = action *requested*, not executed.** Execution happens only when the device next checks in. Confirm via `IntuneDevices` (`DeviceState == "WipeFailed"`, subsequent `LastContact`, or a new `DeviceId`/`CreatedDate` for the same serial after re-enrollment) and `IntuneOperationalLogs` enrollment rows.

```kql
IntuneAuditLogs
| where TimeGenerated > ago(30d) and OperationName in ("wipe ManagedDevice", "locateDevice ManagedDevice", "Delete ManagedDevice", "syncDevice ManagedDevice")
| extend p = parse_json(Properties)
| extend Actor = coalesce(tostring(p.Actor.UPN), tostring(p.Actor.ApplicationName), Identity),
         IntuneDeviceId = tostring(p.TargetObjectIds[0])
| project TimeGenerated, OperationName, Actor, ResultType, IntuneDeviceId, Targets = p.Targets
| join kind=leftouter (
    IntuneDevices | where TimeGenerated > ago(2d) and isnotempty(DeviceId)
    | summarize arg_max(TimeGenerated, DeviceName, SerialNumber, DeviceState, LastContact) by DeviceId
  ) on $left.IntuneDeviceId == $right.DeviceId
```

For "stolen device": audit (who/when issued wipe/locate) → `IntuneDevices` by `SerialNumber` (still `Managed`? `LastContact` after the action?) → Defender `DeviceInfo`/sign-ins via `ReferenceId` = `AadDeviceId`.

## Gotchas

- Prefilter with `Properties has "<intuneDeviceId>"` (bloom filter) before `parse_json`. Do NOT prefilter on action words (`has "locate"`): `Actor.UserPermissions` lists permissions like `RemoteTasks/LocateDevice`, so it matches nearly every row — filter on `OperationName`.
- `parse_json(Properties)` auto-converts ISO-looking strings to datetime (e.g. `DeviceManagementAPIVersion` `5026-07-13` → `5026-07-13T00:00:00.0000000Z`).
- Learn: Wipe/Retire/Delete daily tenant limits 500/1000/1000; Retire/Wipe/Delete take precedence over other pending actions on a device.
- `Delete ManagedDevice` is the only tombstone for devices that vanish from `IntuneDevices`.
- `Properties` in `get_schema` samples is truncated (`…+1 more`); full arrays are present in real rows.
- Companion Entra `AuditLogs`: re-enrollment appears as `Register device` (AdditionalDetails e.g. `Scenario: AutoPilot`, `Device Profile: ExampleProfileName`. `Device Profile` is the tenant's Autopilot profile **name**, not the deployment mode; get the mode from `IntuneOperationalLogs.EnrollmentTypeMessage`); `Recover device local administrator password` (LAPS) can be high-volume automated noise.
