# Azure Security Review Notes

Notes from reviewing Azure subscriptions and Entra ID tenants during external and greybox engagements, written from the pentest side rather than the compliance side. Azure findings age differently from AWS ones because the identity plane is centralized: one Entra tenant decision repeats across every subscription, which makes identity-plane findings both higher impact and easier to fix once found.

## Where Azure actually

fails The recurring failure is not exotic. It is Contributor at subscription scope assigned to a human "temporarily" three years ago, an app registration with `Application` permissions to `Mail.Read` or `Directory.ReadWrite.All` and a client secret that has never rotated, and Conditional Access exclusions that have grown into a shadow auth policy. The exclusion list is the finding I chase first: every CA policy with a `-` excluded user, group, or location is a documented bypass, and clients routinely forget service accounts parked there. Ask for the export (`Get-MgIdentityConditionalAccessPolicy`) and diff exclusions against your user inventory. I once found an entire executive team excluded from MFA because of a "reporting tool" that had been decommissioned.

## Consent grants and the app registration problem

Tenant-wide admin consent is where external attackers live. Review `Get- MgOauth2PermissionGrant` and the app registrations with credentials: for each, check what `Application` (not delegated) roles it holds, who can add credentials, and whether federated identity credentials exist. An owned app registration with `Directory.ReadWrite.All` is effectively a tenant-admin backdoor, and the classic chain I use in greybox tests is: compromised user who is an owner of an app registration, add a new client secret, use the app's application permissions. The fix is not just removing the role; it is moving credential management behind PIM or at minimum alerting on `Update application - Certificates and secrets management` in the audit log.

## RBAC, Key Vault and storage specifics

Walk role assignments with `Get-AzRoleAssignment` at every scope and flag anything above Reader assigned to humans at subscription or management-group scope. For Key Vault, the access policy model versus the RBAC model matters: access policies are per-vault, invisible at scale, and commonly grant `Get` and `List` on secrets far more broadly than anyone remembers. Purge protection and soft delete should both be on, because `Key Vault Contributor` plus no purge protection equals permanent deletion, which I have demonstrated (in a lab, with permission) and which clients find persuasive. For storage, shared key authorization left enabled means the account key bypasses every Conditional Access and RBAC decision you carefully made; where the business allows it, disable it and require Entra auth.

## What scanners

miss Scanners do not model the hybrid seams. A synced user with `onPremisesImmutableId` set is on a different attack path than a cloud- only one; a domain trust back to an on-prem forest means your "cloud is clean" conclusion is worthless if the forest is not. They also miss PIM reality: the license is purchased, the role shows as eligible, but activation requires no approval and no MFA, which makes the entire PIM deployment cosmetic. Check the PIM role settings, not the assignment list.

## Detection and reporting angle

Anchor reporting in the Entra audit log and sign-in logs: name the exact operations (`Add service principal credentials`, `Consent to application`, `Update conditional access policy`) that would have caught each chain, and who performed them. Severity should follow the blast radius of the identity plane: an app registration credential path is a tenant-level finding even if the app looks minor today, because roles change and credentials do not expire on their own.

Scope and authorization. Everything here presumes an authorized assessment with read-only directory roles and explicit client approval for any authentication-path testing. Do not attempt consent-phishing or token theft simulation without it being named in scope.