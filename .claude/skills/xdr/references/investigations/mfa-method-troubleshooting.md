# MFA / authentication-method troubleshooting (Entra)

"MFA prompt never completes", "works on laptop, not on phone", "Authenticator push not arriving", "passkey/QR prompt on phone", "which Authenticator entry to delete", repeated `50074`/`53003` for one user under one CA policy.

Tables: `SigninLogs` (interactive; `AuthenticationDetails`, `ConditionalAccessPolicies`), `AADNonInteractiveUserSignInLogs` (`70043` waves), `AuditLogs` (registrations). Read `tables/SigninLogs.md` + `tables/AuditLogs.md`.

---

## Step 0 — before any method theory

1. **Get the CA policy JSON** for every policy that fails in the user's sign-ins (Graph `identity/conditionalAccess/policies/{id}` with `$expand`/beta → `grantControls.authenticationStrength.allowedCombinations`, `sessionControls.signInFrequency`). `enforcedGrantControls` is blank for strength-based grants — logs won't tell you the combinations.
2. Compare `allowedCombinations` with the methods the user actually has and uses. **A method enabled in the Authentication methods policy but absent from the strength is a trap** (see signature below).
3. Ask for a **screenshot of the failing prompt** + Security info page. Blank-method log rows can't tell you what was on screen.
4. Ask: which Apple/Google account per device? phone replaced/restored? anything pending when Authenticator is opened manually?

## Signature: strength mismatch after phone sign-in

`AuthenticationDetails` in step order: `Passwordless phone sign-in` / `succeeded=true` / "User approved" → step with blank `authenticationMethod`, "MFA required in Azure AD" → `ResultType 50074`.

- Phone sign-in replaced the password, so `password,microsoftAuthenticatorPush` (and other `password,*`) combinations are unreachable. If the custom strength lacks `microsoftAuthenticatorPasswordless`, only a passkey (`fido2`) step-up (or CBA, if enabled) can finish mid-flow. WHfB is not offered after primary authentication: the user must restart and pick it under **Sign-in options** (Learn: troubleshoot-authentication-strengths). That's why Windows users with Hello keys still hit `50074`.
- Device with a usable passkey → next step `Passkey (synced|device-bound)` → success. Device without → dead end. Same user "works on Mac, fails on iPhone".
- Built-in MFA strength includes phone sign-in; custom strengths only if ticked.
- Variant: phone sign-in approved → `Previously satisfied` → `53003` (blocked, not prompted). Fits Learn's "no allowed method the user can register and use → blocked"; plausible for users with no passkey/WHfB/CBA, not proven.
- General rule: **enabled/registered ≠ allowed by the strength**, both directions. Enabled-but-not-in-strength first factor = trap (above). Registered-but-not-in-strength = useless (e.g. passkey under a custom strength without FIDO2; Authenticator Lite push under an "Authenticator push" strength, per Q&A).
- Fix: Authenticator mode `push` for the group (Authentication methods policy), or add phone sign-in to the strength. User-level: **turn off phone sign-in inside the Authenticator app** (work account settings) — push keeps working. **Not** via Security info: deleting the "Passwordless sign-in" row was observed to delete the whole Authenticator registration, push included. Or register a passkey usable on that device.

```kql
SigninLogs
| where TimeGenerated > ago(30d)
| where tostring(AuthenticationDetails) has "Passwordless phone sign-in"
| mv-apply ca = ConditionalAccessPolicies on (where tostring(ca.id) == "<policyId>" | project CaResult = tostring(ca.result))
| mv-apply ad = parse_json(tostring(AuthenticationDetails)) on (summarize Next = make_set_if(tostring(ad.authenticationMethod), tostring(ad.authenticationMethod) != "Passwordless phone sign-in"))
| extend Outcome = iff(ResultType == "0", strcat("ok via ", strcat_array(Next, "+")), ResultType)
| summarize Rows = count(), Users = dcount(UserPrincipalName), OS = make_set(tostring(DeviceDetail.operatingSystem)) by CaResult, Outcome
```
(`mv-apply … where` drops rows where the policy isn't listed — intended here.)

## Noise: ROPC password-check clients (Jamf Connect / Self Service+)

Mac users: `AppDisplayName == "Jamf Connect"`, `AuthenticationProtocol == "ropc"`, resource Microsoft Graph, UA `Self Service+/… CFNetwork/macOS … Darwin/…` → `50076` "Password > MFA required" ~hourly per user under any MFA-on-All-resources policy. Background local↔Entra password check; ROPC can't do MFA. **Filter out before triaging Mac MFA failures** (can outnumber real failures >20:1).
- Password step succeeds → local and Entra passwords match. `50126` from this client = local password out of sync (not spray, unless IP/ASN says otherwise).
- Does **not** affect Jamf Pro check-in/inventory/MDM (device certs + APNs). Disprove "policies not pulling" via `DeviceProcessEvents` `jamf policy` runs, not `DeviceNetworkEvents` (macOS `RemoteUrl` often blank).
- Never "fix" by excluding the Graph-requesting app from MFA CA → MFA-free Graph token for anyone with a password. Preferred: macOS Platform SSO (Secure Enclave key) via MDM, then drop the client's ROPC settings. Workaround if ROPC must stay: private custom-API scope, exclude only that resource.
- Platform SSO's **Platform Credential** satisfies the strength combination "Windows Hello For Business / Platform Credential" and works as a browser passkey (AAGUID `7FD635B3-2EF9-4542-8D9D-164F2C771EFC`) → also gives Macs a local method for strict strengths.

## Query sequence

1. Daily success/fail per device for the user, 30d (`DeviceDetail.deviceId`, OS). Onset = first bad day *inside* the window; check alignment with a `70043` wave (SIF expiry). Browser and app flows can break on different days — split by `ClientAppUsed`.
2. Failures: expand `AuthenticationDetails` **keeping step order** (`strcat_array(make_list(...), " > ")`), classify: blank-method MFA step / named method failed / `53003`. The step *before* the blank one shows which combination path the user was on. Dedupe on `CorrelationId`; time by `authenticationStepDateTime`.
3. `ConditionalAccessPolicies[].result` per policy — which policies actually evaluated (a policy edit N days before onset is irrelevant if the policy never evaluates for the user).
4. `AuditLogs` 90d for the user: `StrongAuthenticationPhoneAppDetail` diffs → table of Authenticator registrations; FIDO2 rows → AAGUID → provider; `SearchableDeviceKey` → NGC (phone sign-in / WHfB) and FIDO keys with creation dates.
5. Matrix: **registered methods × usable on the failing client × allowed by strength**. Suspects = methods offered first (system-preferred / last-used) that the client can't complete or the strength won't accept. **Severity is per client (OS + browser/app), not per user**: the same trap is an outage where no allowed method is reachable, friction where one is (double prompt), and can fail in only one browser (synced passkey lives in another browser's password manager).
6. Recovery: for each failure, the next success on the same OS within N min (e.g. 30) and its method. No recovery = outage; quick recovery = nuisance; the recovering method shows the user's own workaround.
7. Peer cohort: same policy + OS + method mix; who recovered, with which method.
8. **State the scope of every count.** Filtering by `ConditionalAccessPolicies` policy id vs by method gives different numbers (sign-ins that ended at the first factor may not be evaluated by the policy).

## System-preferred authentication (Microsoft-managed default)

Order: TAP > Passkey > External MFA > CBA > Authenticator notifications > TOTP > Telephony > QR > Password; Microsoft-managed applies it to first factor and MFA ("Enabled" state: MFA only). Passkey selection considers device and browser: registering a passkey on one device doesn't mean every device is prompted for it; without a local passkey, the user may get a cross-device QR sheet or must find "Sign in another way". The passkey rank includes WHfB and macOS Platform SSO, but system-preferred offers those at first factor only (never as a mid-flow step-up) and never on another OS. CBA ranks above Authenticator notifications (Learn's table shows rank 4; a note on the same page says "third position" since 2026-03-18 — quote relative order) and fails immediately on devices without certs → same dead-end pattern.

## Hypothesis traps

- **AAGUID = provider, never device.** An iCloud Keychain AAGUID doesn't prove the passkey is on the user's iPhone (separate Apple accounts are common: work Mac, private phone). Prove presence before building on sync.
- Blank-method `50074` = prompt not completed; prompt type unknowable from logs.
- When a control period contradicts the leading hypothesis (same SIF expiry recovered fine earlier), demote it in the summary.
- Correlated events in the window (account restore, admin CA edits, geo blocks): list, rule out cheaply via `ConditionalAccessPolicies` presence and before/after success.

## Authenticator / Security info gotchas

- Security info row ≠ Graph object. One registration can appear as "Passwordless sign-in" + "Push MFA" rows; deleting the passwordless row was observed to delete the **whole** registration (push included). Undocumented — verify in AuditLogs.
- Phone replacements leave identical "iPhone" rows (no version/date in UI). Stale registrations count toward the 5-app limit; Authenticator backup/restore doesn't restore MFA registrations. Delete by ID, admin-side:
  ```powershell
  Get-MgUserAuthenticationMicrosoftAuthenticatorMethod -UserId <upn> | ft Id,DisplayName,DeviceTag,PhoneAppVersion,CreatedDateTime
  Remove-MgUserAuthenticationMicrosoftAuthenticatorMethod -UserId <upn> -MicrosoftAuthenticatorAuthenticationMethodId <id>
  ```
  `Id` = `StrongAuthenticationPhoneAppDetail[].Id`.
- iOS same-device number matching in Outlook/Teams with SSO extension: user must open Authenticator to finish. Anomalous / unfamiliar-location sign-ins send no notification — open app, refresh.
- iOS Authenticator's in-app camera can't scan a WebAuthn QR; use system Camera.
- "Change" link for "method when most advisable is unavailable" sets fallback only; doesn't stop system-preferred choice.
- Strength on All resources without TAP also governs security-info registration unless a separate "Register security information" user-action policy exists (preferred in Interrupt mode) → onboarding/recovery dead-ends.
- After any method change: re-query AuditLogs for resulting state; don't trust UI or audit error text (`clientError` "A system error has occurred" while registration committed).

Sources: Learn — concept-authentication-strengths, concept-authentication-strength-how-it-works, concept-system-preferred-authentication, troubleshoot-authentication-strengths, concept-sms-voice-retirement-experience, how-to-mfa-number-match, how-to-enable-authenticator-passkey, howto-authentication-passwordless-phone (re-read 2026-11-25).
