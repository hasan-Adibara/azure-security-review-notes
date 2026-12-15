# Azure security review: one tenant decision, repeated everywhere you own

Azure security findings age differently from AWS findings, and the reason is structural: one Entra ID tenant decision repeats across every subscription you own. In AWS, ten teams can make ten separate identity mistakes. In Azure, one Conditional Access exclusion or one app registration holding `Directory.ReadWrite.All` becomes a tenant-wide backdoor on the day it is approved. My thesis: the identity plane is where both the danger and the efficiency of the fix live, so the review starts there and works down. A subscription-level review that ignores the tenant is checking the locks on individual doors while the building shares one master key.

The organizing idea I use is exclusion gravity. Every exclusion from a Conditional Access policy does not merely carve out one object -- it bends the whole policy surface around itself. Service principals migrate toward the excluded group, break-glass accounts multiply, vendors get added to the same list, and after two years the exclusion set defines the tenant's real authentication posture while the rule list defines the aspirational one. Gravity explains why exclusions never shrink on their own: nothing in the platform exerts a restoring force, and every audit that reads only the policies exerts none either.

## The exclusion list is the finding

Every Conditional Access policy with excluded users, groups, or named locations is a documented bypass written down by your own staff, and clients routinely forget what they parked there. Ask for the export and diff every exclusion against the user inventory:

```
    Get-MgIdentityConditionalAccessPolicy | \
      Select-Object DisplayName, State, \
        @{n='excl';e={$_.Conditions.Users.ExcludeUsers + $_.Conditions.Users.ExcludeGroups}}
```

Service accounts, break-glass accounts, vendor accounts, and the "reporting tool" principal are the classics. I once found an entire executive team excluded from MFA because of a decommissioned reporting application nobody removed. The lesson: your authentication posture is defined by your exceptions, not your rules. A tenant with five strong policies and one dusty exclusion group has one effective policy, and it is the exclusion. Attackers read exclusions the way auditors read controls -- as the honest statement of what is actually enforced. Break-glass accounts deserve special scrutiny in this diff: two accounts, monitored, exclusion documented, alarm wired -- any other count is drift wearing a procedure's name.

## App registrations are the tenant's real admin surface

For every app registration with credentials, I check three things: which application (not delegated) permissions it holds, who can add credentials to it, and whether federated identity credentials exist. An app with `Directory.ReadWrite.All` or `RoleManagement.ReadWrite.Directory` at application scope is effectively a tenant-admin backdoor, because the client secret never expires through user password policy and works with no Conditional Access evaluation at all -- app-only tokens skip user posture by design. The classic chain I use in greybox tests: compromise a user who is an owner of an app registration, add a new client secret, then exercise the app's existing application permissions. No new role was granted anywhere; the audit trail shows only a credential update on an object the user legitimately owned. The fix is architectural -- credential management for privileged apps behind PIM, plus an alert on `ApplicationManagement` credential updates -- not the removal of one secret. Tenant-wide consent grants deserve the same pass via `Get-MgOauth2PermissionGrant`, because a Graph-wide consent to a forgotten third-party app is standing read access to the tenant's mail and files.

## The operator's decision path

Fork one: read the rules or the exceptions first. The tempting option is reading the rule list because it is the exported artifact every previous audit produced. Wrong turn. Rules without exclusions are marketing; an afternoon on the exclusion diff has consistently produced my highest-severity finding, and starting with rules mostly produces re-confirmations of what the client already believes. Exceptions first, rules second, every time.

Fork two, on finding an app registration whose owner you have compromised in a greybox test: add the secret or report the potential. The tempting move is adding the secret to prove the chain end to end. The right version: add the secret only with explicit written sign-off in the SOW, remove it immediately after the single validation call, and capture the removal event too. Absent sign-off, demonstrate the *capability* (ownership plus permission JSON) and stop.

Fork three, when the client asks you to validate spray resistance: spray or simulate. The wrong turn is a real spray against the production tenant, because smart lockout and Entra's familiar-IP logic make real spray both operationally noisy and unreliable as a measurement -- you learn about lockout thresholds, not about credential quality, and locked accounts are user-visible harm. The right approach is sampling a designated test cohort with agreed credentials, or reading the sign-in failure telemetry they already have.

## The arithmetic of spray and secrets

Spray math decides feasibility, and defenders rarely run it. Against a 10,000-user tenant with 3 passwords per cycle, one attempt per user per password: 30,000 authentication events spread over hours sits under most lockout thresholds since lockout counts per-user, not per-source -- the entire attack is roughly 3 attempts per user, spread across the day. Success at a 0.5% weak-credential rate yields 50 accounts per cycle. That is why lockout policy does not stop spraying, and why failure-code telemetry (50053/50074 clustering) is the only durable detection. On the secret side, guessing is not the threat model for app credentials -- *ownership* is. One number I compute in every review: the age of the oldest active client secret. At 30+ months, the credential review process does not exist.

## Subscription RBAC: Contributor is forever

The recurring subscription finding is not exotic. It is Contributor at subscription scope assigned to a human "temporarily" three years ago, and Owner on a resource group containing a production key vault. Human assignments drift; PIM eligibility makes drift visible and revocable. I review with two lenses: who can change identity-plane objects (assign roles, modify vault access policies, rotate keys) versus who can read data. The first lens is the escalation set; the second is the exfiltration set. Custom role definitions deserve their own hour, because a custom role including `Microsoft.Authorization/*/write` under a misleading name is a common accidental elevation -- the permissions JSON is the truth, the name is marketing. One more point: in Azure the management plane and the data plane are usually one credential apart, and reviewers who only test the data plane are testing the smaller prize.

## Managed identities versus the secret economy

Every service principal with a client secret in a Key Vault, app setting, or pipeline variable is a credential whose rotation will reliably fail on schedule. Managed identities remove the credential entirely, which is why their absence is a finding and not a style preference. When I do find secrets, the review question becomes reachability: who can read the Key Vault (`Microsoft.KeyVault/vaults/secrets/getSecretAction` or the legacy access-policy `Get` on secrets), who can read App Service configuration, who can export pipeline variable groups. A credential in a variable group readable by every Contributor in the DevOps project is a grant to everyone on that list. The consequence: Azure's convenience features concentrate credentials; review the concentration points, not the count. Key Vault gets one extra question the dashboards do not ask: is purge protection and soft delete on?

## Hybrid identity is where the estate's history leaks

Entra Connect, pass-through authentication agents, and legacy authentication protocols are the seams between the tenant and the on-premises directory. The legacy-protocol report in Entra sign-in logs is a direct measure of attacker opportunity: basic auth against Exchange Online or POP/IMAP endpoints is where password spray lives, and Microsoft's basic-auth deprecation was the single largest authentication hardening event of the decade for these tenants. A synced on-premises admin account means the on-premises Active Directory is now inside the part of your cloud estate where trust ends, whether or not anyone drew it that way on the architecture diagram. The dull corollary nobody budgets for: the domain-join path means the security of Entra ID is now partially decided by patch discipline on servers most cloud teams have never seen.

## Guest accounts and the audit trail that decides the incident

B2B guest accounts are the quietest persistent-access finding in most tenants. Guests never expire unless an access reviews policy forces the question, they frequently hold direct resource assignments that bypass group-based governance, and their home tenant's security is entirely outside your control. An access review that has never run is not a control; it is an intention. I enumerate guests via `Get-MgUser -Filter "userType eq 'Guest'"`, check direct assignments, and report any with write permission as persistent external access with no expiry. The fix: recurring access reviews with automatic removal.

The detection side decides how the eventual incident reads, so the telemetry list is concrete and short. Sign-in logs filtered to failure reasons 50053 (account locked) and 50074/50126 (bad credentials) across many users from few sources is spray in progress; failure reason 50158 with legacy clients is basic-auth persistence attempts; audit category `ApplicationManagement` credential updates on privileged app registrations are the backdoor chain mid-flight; `Add member to role` events outside PIM activation windows are unexplained admin grants. Each maps to an Entra sign-in or audit log field you can route to the SIEM today; the spray detection is one KQL query away:

```
    SigninLogs
    | where TimeGenerated > ago(1d) and ResultType in ("50053","50074","50126")
    | summarize attempts=count(), users=dcount(UserPrincipalName) by IPAddress
    | where users > 20 or attempts > 100
```

| Signal | Log source / field | Meaning | Noise |
|---|---|---|---|
| Failures 50053/50074, many users, few IPs | SignInLogs status.errorCode | password spray | low |
| Secret added to privileged app | AuditLogs ApplicationManagement | backdoor in progress | near zero |
| Role assignment outside PIM window | AuditLogs RoleManagement | unexplained admin grant | low |
| Legacy-auth success count rising | SignInLogs clientAppUsed | basic-auth foothold | medium |
| Consent grant to new third-party app | AuditLogs ConsentApplication | OAuth phishing aftermath | low |
| Guest with direct role assignment | RBAC + guest inventory | persistent external access | low |

## What the review costs in noise

Even read-heavy review work writes events into a tenant that may be mid-incident. Cost accounting, quietest to loudest: Graph reads of policy and role definitions produce only token-issuance sign-ins for the service principal you review with -- negligible. `Get-MgUser` sweeps across tens of thousands of guests are likewise invisible. The first genuinely visible item is any privileged-role activation through PIM (time-stamped, often alert-wired), so batch your activations once instead of trickling them. Loudest of all: app-credential writes and role-assignment changes, which are the same events you told the client to alert on -- if you perform them, do it in an agreed window with the SOC informed, or you will be the incident they investigate during your debrief. I have seen a reviewer's own secret-add trigger a client's brand-new detection, and the resulting scramble cost more goodwill than any finding bought.

## Failure modes during the review

The Graph queries fail politely, which is the danger. `Get-MgIdentityConditionalAccessPolicy` without `-All` returns only the first page (default 100), so a tenant with 120 policies silently loses 20 -- the wrong recovery is analyzing the page you got; the right one is `-All` or explicit `-PageSize`. The guest filter fails differently: `userType eq 'Guest'` misses members-turned-guests and external identities in some sync states, so cross-check the count against the portal's guest total before writing the finding. PIM hides the third trap: role *eligibility* is not active assignment, and reviews that read only `Get-MgRoleManagementDirectoryRoleAssignment` miss the eligible set entirely -- pull `RoleEligibilitySchedules` too, because eligibility is one approval away from assignment. And the audit log itself: ApplicationManagement events can lag 30-60 minutes, so a "nothing happened after my secret test" conclusion drawn five minutes after the test is worthless. Wait, re-query, then conclude.

The tenant pattern that sticks: on one engagement the client could produce flawless Conditional Access documentation for 40,000 employees, and their entire support desk of eleven contractors was excluded from every policy via one group named `Legacy-Test-DoNotUse`. The group had been safe when created. It was not safe at the moment of my review, and no control in the tenant had ever been asked to notice. The exclusion survived four audits because every audit read the policies; none read the exceptions.

## What I would attach my name to

Azure gives you a centralized identity plane, which means one good decision protects everything and one bad decision exposes everything. Spend the review where decisions compound: exclusions, app credentials, and the seams to the directory you forgot you owned.

## The dialectic: the strongest defense, stated honestly

The strongest Entra posture I have reviewed: Conditional Access on every application with device compliance and location constraints, no legacy authentication protocols permitted anywhere, admin accounts in privileged identity management with just-in-time activation and audit trails, workload identities federated with managed identities rather than client secrets, and the app registration inventory reconciled monthly with credential expiry alerts ninety days out. Stated that way, the tenant kill chain has no first rung.

The bypass evolution, each rung earned. Conditional Access dies to the exclusion list: break-glass accounts, service exceptions, and "temporary" exclusions that became permanent are the routes an attacker walks with your own policy engine's blessing. Legacy auth disablement dies to apps that speak modern protocols badly: half-configured IMAP clients still surface as non-interactive sign-ins under a dozen subtle client names. Managed identities die to the role they carry: credential-less, but if the assignment is Contributor on the subscription, the privilege is the same -- only the theft mechanics changed. App registration hygiene dies to consent: a user-granted consent to a third-party app is a service principal nobody inventoried. The defense genuinely holds where a named team owns tenant-level identity decisions, and fails wherever that ownership is federated to app teams.

## End-to-end trace: one app secret, from leak to persistence

Follow one artifact: a client secret for a multi-tenant app registration, found in a public repo.

1. Discovery. The tester finds `ClientSecret` in a repo's config file, plus the tenant ID in the same file. Transition: a repository becomes an identity artifact.
2. Authentication. The secret is exchanged at `login.microsoftonline.com/<tenant>/oauth2/v2.0/token` with scope `https://graph.microsoft.com/.default`. Transition: a string becomes a Graph access token.
3. Recon. With Graph access, the app lists users and service principals its Application permissions allow -- frequently `User.Read.All` or worse. Transition: token becomes a directory map.
4. Persistence. The app's own credentials can be rotated only by its owner, but if the compromised principal holds `Application.ReadWrite.All` -- the most over-granted permission in real tenants -- it registers a new app and adds a certificate credential with a two-year validity.
5. Dormancy. The new app is invisible in every dashboard the client reads: no sign-ins for months, no conditional access on application-only flows.
6. Use. Months later, the certificate authenticates silently and pulls tenant data through the same Graph permissions. Transition: latency becomes breach.

The audit lesson: the secret that leaked was a commodity; the permission that let it self-persist was the finding. Severity belongs to step 4, and step 4 is invisible unless Application permissions are inventoried and change-alerted.

## Actor tiers: the same tenant, three opponents

Script kiddie: password-sprays the tenant with the classic AADSTS error-code oracle and runs Graph enumeration with public tools until throttled.

Organized intrusion set: enters through a consent phishing flow or a leaked app secret, then moves slowly: reads mail and files under application permissions, which do not generate user-visible sign-ins, and paces Graph calls under throttling thresholds. Defenders see nothing in sign-in logs; the trail lives in the unified audit log's application operations, which most tenants never query.

Advanced actor: targets the hybrid trust -- an ADFS server's token-signing certificate, or the Entra Connect sync account's credentials -- and owns identity itself. Every downstream check passes because the IdP is the check. Defenders see valid sign-ins with valid MFA; detection requires monitoring the infrastructure that mints identity.

## Detection engineering artifact: KQL for over-privileged app creation

The rule keyed on step 4 -- a principal granting itself new directory-wide application permissions:

```
AuditLogs
| where OperationName in ("Add delegated permission grant",
      "Add app role assignment to service principal",
      "Update application -- Certificates and secrets management")
| where initiatedBy_app_servicePrincipal initiationType == "app"
| extend actor = tostring(parse_json(tostring(initiatedBy.user)).userPrincipalName)
| summarize count() by OperationName, actor
| where count_ >= 1
```

False-positive budget: legitimate admins make these changes constantly, but they act as users, not application identities -- the rule keys on app-initiated grants, which in a healthy tenant are nearly zero. The genuine noise is identity governance automation doing its own grants; those are a fixed allowlist of service principal IDs, enumerated once. After allowlisting, expect a handful of events per year. Deployment cost is parsing the audit log's JSON detail -- which most tenants ingest but never parse.

## What I would hunt next

Three surfaces. Consent grants: I would dump every service principal with user-granted consent and hunt the multi-tenant apps nobody in the business can name. The Connect account: the Entra Connect sync account's actual permission footprint, because it is the one account with directory-write by design. And cross-tenant B2B inventory: every guest account with an active session and no owner, where "no owner" is measured by whether any human acknowledges the invitation. The tenant's real attack surface is its identity graph, not its subscriptions; hunt the edges nobody drew.

## Proof of concept

`v5-poc/azure-security-review-notes-poc.py` is the app-registration inventory audit as a runnable script: it walks exported `az ad app list` JSON and grades the backdoor classes -- Graph application-scope roles such as `Directory.ReadWrite.All` (app-only tokens skip Conditional Access by design), client-secret age, multi-tenant audience, and ownerless apps.

```
for access in ra.get("resourceAccess", []):
    if access.get("type") == "Role":
        perm = DANGEROUS_APP_ROLES.get(access.get("id"))
        if perm:
            add("HIGH", "%s: %s at application scope" % (name, perm))
```

Expected output on the embedded fixtures: HIGH lines for the application-scope `Directory.ReadWrite.All` grant and the ownerless multi-tenant app, MED lines for the 58-month client secret and the multi-tenant audience, ending "SUMMARY: 4 findings across 2 app registrations" with exit 1.

## The lab

`v5-lab/azure-security-review-notes-lab.yml` runs the audit offline against its fixtures -- nothing is written to any tenant -- with a 20-minute recipe for exporting a real inventory via `az ad app list` plus the Conditional Access exclusion diff.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## The senior layer

### Where it breaks at scale
Role-assignment sprawl is the visible finding; the senior surface is *Entra ID as the real control plane* — every Azure RBAC assignment is downstream of an Entra role, a conditional-access gap, or an app registration whose client secret has outlived its project. At scale you audit the identity plane first: the app registrations with `Directory.ReadWrite.All` and no owner, the legacy service principals with passwords, the CA policies with one exception that guts them.

### The advanced variant
Three lines past RBAC: *managed-identity abuse paths* (which identities can be assumed from which compute, tested from a compromised workload's position — the SSRF-to-IMDS chain has an Azure twin with different metadata headers), *the subscription-as-boundary question* (does one subscription's compromise stay contained — test the management-group inheritance and the delegated Lighthouse edges), and *hybrid trust* (the sync account that writes passwords into on-prem AD is the single most valuable credential in most estates; audit its protection as Tier-0, because it is). The advanced report organizes findings by trust root, not by resource type.

### The hand-off
The hybrid-identity continuation is `active-directory-attack-paths`; metadata-chain detail is `ssrf-exploitation-chains`; right-sizing pairs with `iam-least-privilege-playbook`; multi-cloud peers are `aws-security-review-notes` and `gcp-security-review-notes`.
