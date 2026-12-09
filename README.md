# Azure Security Review Notes

Azure security findings age differently from AWS findings, and the reason is structural: one Entra ID tenant decision repeats across every subscription you own. In AWS, ten teams can make ten separate identity mistakes. In Azure, one Conditional Access exclusion or one app registration with `Directory.ReadWrite.All` becomes a tenant-wide backdoor on the day it is approved. My thesis after years of reviewing these estates: the identity plane is where both the danger and the efficiency of the fix live, so the review should start there and work down, not the other way around. A subscription-level review that ignores the tenant is checking the locks on individual doors while the building shares one master key.

## The exclusion list is the finding

Every Conditional Access policy with excluded users, groups, or named locations is a documented bypass written down by your own staff, and clients routinely forget what they parked there. Ask for the export via `Get-MgIdentityConditionalAccessPolicy` and diff every exclusion against your user inventory: service accounts, break-glass accounts, vendor accounts, and the "reporting tool" principal are the classics. I once found an entire executive team excluded from MFA because of a decommissioned reporting application nobody removed. The second-order meaning is that your authentication posture is defined by your exceptions, not your rules. A tenant with five strong policies and one dusty exclusion group has one effective policy, and it is the exclusion. Attackers read exclusions the way auditors read controls -- as the honest statement of what is actually enforced.

## App registrations are the tenant's real admin surface

For every app registration with credentials, I check three things: which `Application` (not delegated) roles it holds, who can add credentials to it, and whether federated identity credentials exist. An app with `Directory.ReadWrite.All` or `RoleManagement.ReadWrite.Directory` at application scope is effectively a tenant-admin backdoor, because the client secret never expires through user password policy and works without any Conditional Access evaluation. The classic chain I use in greybox tests: compromise a user who is an owner of an app registration, add a new client secret, then use the app's existing application permissions. No new role was granted anywhere, and the audit trail shows only a credential update on an owned object. The fix is architectural -- credential management for privileged apps behind PIM, alerts on `Update application -- Certificates and secrets management` -- not the removal of one secret. Legacy `Microsoft Graph` and Azure AD Graph permissions on tenant-wide consent grants deserve the same pass; `Get-MgOauth2PermissionGrant` for anything consented tenant-wide.

## Subscription RBAC: Contributor is forever

The recurring subscription finding is not exotic. It is Contributor at subscription scope assigned to a human "temporarily" three years ago, and Owner on a resource group that contains a production key vault. Human assignments drift; PIM eligibility at least makes drift visible and revocable. I review with two lenses: who can change identity-plane objects (assign roles, modify vault access policies, rotate keys) versus who can read data. The first lens is the escalation set; the second is the exfiltration set. Custom role definitions deserve their own hour, because a custom role that includes `Microsoft.Authorization/*/write` under a misleading name is a common accidental elevation. Second-order point: in Azure, the management plane and the data plane are usually one credential apart, and reviewers who only test the data plane are testing the smaller prize.

## Managed identities versus the secret economy

Every service principal with a client secret or certificate in a Key Vault, app setting, or pipeline variable is a credential with an owner who has to rotate it, and rotation is the step that reliably fails. Managed identities remove the credential entirely, which is why their absence is a finding and not a style preference. When I do find secrets, the review question becomes reachability: who can read the Key Vault (`get` on secrets permission), who can read the App Service configuration, who can export the pipeline variables. A credential in a variable group readable by every contributor in the DevOps project is a grant to everyone on that list. The second-order meaning is that Azure's convenience features concentrate credentials, so the review of concentration points matters more than the count of secrets.

## Hybrid identity is where the estate's history leaks

Entra Connect, pass-through authentication agents, and legacy authentication protocols are the seams between the tenant and the on-premises directory. Legacy protocol reports in Entra sign-in logs are a direct measure of attacker opportunity: basic auth against Exchange Online or POP/IMAP endpoints is where password spray lives, and Microsoft's deprecation of basic auth was the single largest authentication hardening event of the decade for these tenants. I check whether smart lockout is effectively configured, whether password hash sync or pass-through is in use, and whether any synchronized account holds tenant admin roles. A synced on-premises admin account means the on-premises Active Directory is now part of your cloud trust boundary, whether or not anyone drew it that way on the architecture diagram.

## Guest accounts and the forgotten external plane

B2B guest accounts are the quietest persistent-access finding in most tenants. Guests never expire unless an access reviews policy forces the question, they frequently hold direct resource assignments that bypass group-based governance, and their home tenant's security is entirely outside your control. An access review that has never run is not a control; it is an intention. I enumerate guests, check their direct assignments, and report the ones with any write permission as persistent external access with no expiry. The fix is boring and effective: recurring access reviews with automatic removal.

## Closing

Azure gives you a centralized identity plane, which means one good decision protects everything and one bad decision exposes everything. Spend the review where decisions compound.

-- In a centralized identity model, your security posture is not your policy list -- it is your exception list, and it expires exactly never.
