# LAB-ONLY: Entra ID app-registration inventory audit. Read-only. Runs
# offline against exported JSON from YOUR OWN tenant:
#   az ad app list --all > apps.json   (or Get-MgApplication | ConvertTo-Json)
#
# What it proves: app registrations, not roles, are the tenant's real admin
# surface. One pass grades the backdoor classes: application-scope
# Directory.ReadWrite.All (app-only tokens skip Conditional Access by
# design), aged client secrets, multi-tenant apps with no owner, and
# principals whose owner list is empty -- nobody to revoke.
#
# Expected output shape:
#   [HIGH] reporting-prod: Directory.ReadWrite.All at application scope
#   [MED]  reporting-prod: client secret age 34 months
#   [MED]  vendor-sync: multi-tenant (signInAudience=AzureADMultipleOrgs)
#   [HIGH] vendor-sync: no owners -- nobody to revoke
#   SUMMARY: 4 findings across 2 app registrations (exit 1 on HIGH)

import json
import sys
from datetime import datetime, timedelta

# Fixture in the shape of `az ad app list`. Replace with a real export for
# a live run; field names are identical.
NOW = datetime(2026, 12, 10)
APPS = [
    {
        "displayName": "reporting-prod",
        "signInAudience": "AzureADMyOrg",
        "requiredResourceAccess": [
            {"resourceAppId": "00000003-0000-0000-c000-000000000000",  # Graph
             "resourceAccess": [
                 {"id": "19dbc75e-c2e2-444c-a770-ec69d8559fc7",  # Directory.ReadWrite.All
                  "type": "Role"}]}]},
    {
        "displayName": "vendor-sync",
        "signInAudience": "AzureADMultipleOrgs",
        "passwordCredentials": [
            {"displayName": "secret-2024",
             "endDateTime": (NOW - timedelta(days=1030)).isoformat() + "Z"}],
        # owners absent: the export shows an empty owner list
    },
]

# The Graph app-role IDs that matter at APPLICATION scope. App-only tokens
# carrying these skip user posture entirely: no MFA, no CA, no session
# controls -- the client secret is a tenant-admin credential that never
# answers to Conditional Access.
GRAPH = "00000003-0000-0000-c000-000000000000"
DANGEROUS_APP_ROLES = {
    "19dbc75e-c2e2-444c-a770-ec69d8559fc7": "Directory.ReadWrite.All",
    "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8": "RoleManagement.ReadWrite.Directory",
    "1bfefb4e-e0b5-418b-a88b-30c68fdaa498": "Application.ReadWrite.All",
}

findings = []


def add(sev, msg):
    findings.append(sev)
    print("[%s] %s" % (sev, msg))


def audit_app(app):
    name = app.get("displayName", "?")

    # Application-scope Graph permissions: the quiet tenant-admin surface.
    for ra in app.get("requiredResourceAccess", []):
        if ra.get("resourceAppId") != GRAPH:
            continue
        for access in ra.get("resourceAccess", []):
            if access.get("type") == "Role":
                perm = DANGEROUS_APP_ROLES.get(access.get("id"))
                if perm:
                    add("HIGH", "%s: %s at application scope" % (name, perm))

    # Secret age: the credential inventory metric. A 30+ month secret
    # means the rotation process does not exist.
    for cred in app.get("passwordCredentials", []):
        end = cred.get("endDateTime", "")
        try:
            expiry = datetime.fromisoformat(end.replace("Z", "+00:00")).replace(tzinfo=None)
        except ValueError:
            continue
        age_months = (NOW - expiry + timedelta(days=730)).days // 30
        if age_months >= 30:
            add("MED", "%s: client secret age %d months" % (name, age_months))

    # Multi-tenant without owners: an app installable by any tenant with
    # nobody in yours to revoke it.
    if app.get("signInAudience") == "AzureADMultipleOrgs":
        add("MED", "%s: multi-tenant (signInAudience=AzureADMultipleOrgs)" % name)
        if not app.get("owners") and "owner" not in json.dumps(app).lower():
            add("HIGH", "%s: no owners -- nobody to revoke" % name)


def main():
    for app in APPS:
        audit_app(app)
    high = findings.count("HIGH")
    print("SUMMARY: %d findings across %d app registrations"
          % (len(findings), len(APPS)))
    return 1 if high else 0


if __name__ == "__main__":
    sys.exit(main())
