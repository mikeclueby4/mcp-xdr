# SigninLogs (+ AADNonInteractiveUserSignInLogs)

Sentinel tables via `run_sentinel_query`. Use `TimeGenerated` (not `Timestamp`).

## union type-mismatch gotcha

`LocationDetails` and `DeviceDetail` have **different types** in the two tables:

| Column | `SigninLogs` | `AADNonInteractiveUserSignInLogs` |
|---|---|---|
| `LocationDetails` | `dynamic` | `string` |
| `DeviceDetail` | `dynamic` | `string` |

After `union`, Log Analytics **splits each type-conflicting column** into `<Col>_dynamic` and `<Col>_string`; the bare name no longer exists (applies to `DeviceDetail`, `LocationDetails`, `ConditionalAccessPolicies`):
```
SEM0100: 'extend' operator: Failed to resolve scalar expression named 'DeviceDetail'
```

**Fix:** coalesce the two split columns (`column_ifexists` keeps it working if only one variant is present):

```kql
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(1d)
| extend dd = parse_json(coalesce(tostring(column_ifexists("DeviceDetail_dynamic", "")), tostring(column_ifexists("DeviceDetail_string", ""))))
| extend ld = parse_json(coalesce(tostring(column_ifexists("LocationDetails_dynamic", "")), tostring(column_ifexists("LocationDetails_string", ""))))
| project TimeGenerated, UserPrincipalName, AppDisplayName, ResultType, IPAddress,
    Country = tostring(ld.countryOrRegion), City = tostring(ld.city),
    OS = tostring(dd.operatingSystem), DeviceId = tostring(dd.deviceId), Browser = tostring(dd.browser)
```
Same for `ConditionalAccessPolicies_dynamic/_string`. Querying `SigninLogs` alone has no split: `DeviceDetail`, `LocationDetails`, `ConditionalAccessPolicies` are plain dynamic.

## SigninLogs-alone type quirk

`AuthenticationDetails` is **string** (even in SigninLogs): `mv-expand a = AuthenticationDetails` fails with `SEM0447: expanded expression expected to have dynamic type`. Use `mv-expand a = parse_json(tostring(AuthenticationDetails))`. `ConditionalAccessPolicies` and `DeviceDetail` are dynamic and can be mv-expanded / dotted directly.

## Key columns

| Column | Notes |
|---|---|
| `UserPrincipalName` | Sign-in identity |
| `IPAddress` | Source IP — use `IPV6_MATCH()` for comparisons |
| `ResultType` | `"0"` = success; non-zero = error code (string, not int) |
| `AppDisplayName` | Application name |
| `LocationDetails` | JSON: `city`, `state`, `countryOrRegion`, `geoCoordinates` |
| `DeviceDetail` | JSON: `deviceId`, `displayName`, `operatingSystem`, `browser`, `isCompliant`, `isManaged`, `trustType` |
| `ConditionalAccessPolicies` | `dynamic` in SigninLogs, `string` in AADNonInteractiveUserSignInLogs — split after union (see above). `enforcedGrantControls` is empty for policies using authentication strength |
| `AuthenticationDetails` | String-typed JSON array of auth steps (needs `parse_json(tostring())`). Failed MFA step with blank `authenticationMethod` + `authenticationStepResultDetail = "MFA required in Azure AD"` = user never completed/reached a method (abandoned at picker), not a rejected credential |
| `IsInteractive` | `bool` — `true` for interactive sign-ins only (SigninLogs always true; AADNonInteractive always false) |
| `UniqueTokenIdentifier` | Token ID for cross-table correlation |
| `SessionId` | Session grouping |
| `IsThroughGlobalSecureAccess` | Global Secure Access path indicator |

## AuthenticationDetails — MFA forensics

- Keep **step order** (`strcat_array(make_list(...), " > ")`); `make_set` across a sign-in loses which step preceded the failure.
- `Passwordless phone sign-in` succeeded → blank-method "MFA required in Azure AD" → `50074` = CA authentication strength doesn't accept phone sign-in; `password,*` combinations now unreachable. See `investigations/mfa-method-troubleshooting.md`.
- Blank method = prompt not completed; which prompt was shown is unknowable from logs.
- Interrupted sign-ins: `TimeGenerated` lags `authenticationStepDateTime` by up to ~50 min; one flow can emit several rows with one `CorrelationId` — dedupe before counting attempts.
- `50133` right after security-info edits, with no password-change audit event: session invalidated by credential change (observed once, unverified).
- `mv-apply ca = ConditionalAccessPolicies on (where tostring(ca.id) == "<id>" …)` drops rows where the policy isn't listed — use `mv-expand` + filter if you need them.

## Identifying the real client

`AppDisplayName` = app registration, not the client binary. Use `UserAgent` + `AuthenticationProtocol` (`ropc`, `deviceCode`, `none`, …). Example: `AppDisplayName "Jamf Connect"` + `ropc` + UA `Self Service+/…` = Jamf Self Service+ background password check → constant `50076` under MFA CA (noise; see `investigations/mfa-method-troubleshooting.md`). `50126` from it = local password out of sync.

## `Windows Sign In` app (`38aa3b87-a06d-4817-b275-7a316988d93b`) — CA never applies

Desktop logon/unlock on Entra-joined and hybrid-joined Windows devices (PRT acquisition); rows land in both `SigninLogs` and `AADNonInteractiveUserSignInLogs`. `ConditionalAccessStatus` is `notApplied` even in tenants with "All resources" CA policies (observed: ~48k rows/30 d, 0 exceptions).
- **Docs** (Learn: sign-in log activity details, monitoring FAQ): "Conditional Access policies don't apply to Windows Sign-in or Windows Hello for Business. Conditional Access policies protect sign-in attempts to cloud resources, not the Windows sign-in process." Docs don't name this AppId or say whether it can be targeted in a policy (observed only: no CA evaluation).
- Implication: CA-excluded or password-only accounts can still log on to a device; CA bites later, when apps request tokens. Don't read `notApplied` here as a CA gap.
- Seen `ResultType`: `0`, `50126`, `50053`, `50055`, `50155` (device auth failed); non-interactive `220501`, `50173`, `70008`, `140000`. No guest rows (Learn device FAQ: guests can't sign in to Entra-joined devices).

```kql
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(7d) and AppId == "38aa3b87-a06d-4817-b275-7a316988d93b"
| summarize count() by Type, ConditionalAccessStatus, UserType
```

## ResultType — common codes

`"0"` = success. Common failure codes: `50053` (account locked / malicious IP block), `50126` (wrong password), `50074` (MFA required), `50076` (MFA needed), `70044` (session expired), `70043` (refresh token invalid due to CA sign-in frequency — high-volume normal churn), `53003` (blocked by CA), `50097` (device authentication required — normal on unregistered devices), `70008` (expired refresh token/auth code), `50089` (flow token expired).

## DeviceDetail OS version caveat

iOS `DeviceDetail.operatingSystem` can show a frozen Safari-UA version (e.g. `Ios 18.7`) for browser/webview sign-ins, while broker/app sign-ins from the same phone show the real version (e.g. `Ios 27.x`). Browser rows may also lack `deviceId`. Don't infer OS version/EOL from browser rows alone.

## AADNonInteractiveUserSignInLogs-only columns

`SignInEventTypes` (array string, e.g. `["nonInteractiveUser"]`), `ConditionalAccessPoliciesV2` (dynamic, newer format).
