# Sign-In Log Review (PowerShell)

A short PowerShell script that reviews a sign-in log for signs of credential attacks: repeated failures, one IP failing against many accounts, and a success that comes right after a run of failures.

> **All data in `sample-signins.csv` is simulated.** The domain is fictional and the IPs come from the ranges reserved for documentation (RFC 5737).

## Files

| File | Purpose |
|---|---|
| `sample-signins.csv` | 22 simulated sign-in events (Timestamp, Username, IPAddress, Result) |
| `Review-SignIns.ps1` | The review script |

## Run it

```powershell
.\Review-SignIns.ps1 -Path .\sample-signins.csv
# Lower the flag threshold:
.\Review-SignIns.ps1 -Path .\sample-signins.csv -Threshold 3
```

If PowerShell blocks the script, run `Set-ExecutionPolicy -Scope Process Bypass` first. That setting lasts only for the current window.

## What the script does

1. `Import-Csv` loads the log and casts `Timestamp` to `[datetime]` so events sort in time order, not alphabetically.
2. `Where-Object` keeps the failures.
3. `Group-Object` counts failures by **user** and by **source IP**, along with how many different users each IP failed against.
4. It prints the full timeline for the user with the most failures.
5. It walks each user's events in order and flags any **success that follows `-Threshold` (default 5) or more consecutive failures**.

## Findings

**Failures by user:** `jsmith` has 6. No one else has more than 2.

**Failures by IP:** `203.0.113.66` has 9 failures against **4 different accounts**. Every other IP has failed against one account.

**Timeline for jsmith:**

| Time | IP | Result |
|---|---|---|
| 12-01 08:40 | 192.0.2.18 | Success (normal office IP) |
| 12-01 22:47:02 – 22:48:21 | 203.0.113.66 | 6 × Failure, about 15 seconds apart |
| 12-01 22:48:39 | 203.0.113.66 | **Success** |
| 12-02 07:55 | 192.0.2.18 | Success (back on the normal IP) |

**Flagged:** `jsmith`, with 6 failures and then a success from 203.0.113.66.

### My read

- The failures come at a steady rate of about one every 15 seconds, from an IP jsmith has never used, at 10:47 PM. That pattern looks automated. A person retyping a forgotten password usually isn't that regular.
- Three minutes later, the same IP tried `dlee`, `rpatel`, and `mgarcia` once each. Trying a few accounts from one source is consistent with password spraying.
- `twright` (2 failures and then a success) and `akim` (1 and then a success) look like ordinary typos: few attempts, a known IP, normal hours.

### What the log can't tell you

A successful sign-in shows that someone had the right credentials. It doesn't show who that person was. To confirm or rule out a compromise, I would check:

- Whether MFA was required and how it was satisfied (Entra ID records this as `authenticationRequirement` / MFA detail)
- The device and user agent behind the 22:48 success
- What the session did next: mailbox rules, new MFA methods registered, file downloads
- Whether jsmith recognizes the activity

**Recommended action:** Treat jsmith as a possible compromise until those checks are done. Revoke the account's sessions, reset the password, review the registered MFA methods, and block or watch 203.0.113.66.

## Mapping to Entra ID

An Entra ID sign-in log export uses different column names. Rename the columns to match (`createdDateTime` → `Timestamp`, `userPrincipalName` → `Username`, `ipAddress` → `IPAddress`, status → `Result`), and the logic doesn't change. In Microsoft Sentinel, the same detection would be written in KQL against the `SigninLogs` table.
