#!/usr/bin/env python3
import subprocess
import json
import requests
import argparse

GRAPH = "https://graph.microsoft.com"
API = GRAPH + "/v1.0"
BETA = GRAPH + "/beta"


def get_cli_token():
    """Acquire Graph token using Azure CLI."""
    out = subprocess.check_output(
        ["az", "account", "get-access-token", "--resource-type", "ms-graph"],
        text=True
    )
    return json.loads(out)["accessToken"]


def graph_get(url, token):
    headers = {"Authorization": f"Bearer {token}"}
    resp = requests.get(url, headers=headers)
    if resp.status_code != 200:
        raise Exception(f"Graph API error {resp.status_code}: {resp.text}")
    return resp.json()


def get_signed_in_user(token):
    return graph_get(f"{API}/me", token)


def get_user_groups(user_id, token):
    try:
        data = graph_get(f"{API}/users/{user_id}/memberOf", token)
    except Exception as e:
        print(f"Failed to get user groups: {e}")
        return []
    
    return data.get("value", [])


def get_active_pim_assignments(user_id, token):
    url = (
        f"{BETA}/roleManagement/directory/roleAssignmentScheduleInstances"
        f"?$filter=principalId eq '{user_id}'"
    )
    try:
        return graph_get(url, token).get("value", [])
    except Exception as e:
        print(f"Failed to get active PIM assignments: {e}")
        return []


def get_eligible_pim_roles(user_id, token):
    url = (
        f"{BETA}/roleManagement/directory/roleEligibilitySchedules"
        f"?$filter=principalId eq '{user_id}'"
    )
    try:
        return graph_get(url, token).get("value", [])
    except Exception as e:
        print(f"Failed to get eligible PIM roles: {e}")
        return []


def get_group_rbac_assignments(group_id, subscription_id=None, management_group_id=None):
    """Uses az CLI for RBAC assignments (Graph cannot do this)."""
    try:
        cmd = ["az", "role", "assignment", "list", "--assignee", group_id]
        if subscription_id:
            cmd.extend(["--subscription", subscription_id])
        if management_group_id:
            cmd.extend(["--scope", f"/providers/Microsoft.Management/managementGroups/{management_group_id}"])
        out = subprocess.check_output(cmd, text=True)
        return json.loads(out)
    except subprocess.CalledProcessError:
        print(f"Failed to get RBAC assignments for group {group_id}")
        return []


def get_group_app_roles(group_id, token):
    url = f"{API}/groups/{group_id}/appRoleAssignments"
    try:
        return graph_get(url, token).get("value", [])
    except Exception as e:
        print(f"Failed to get group app roles: {e}")
        return []

def classify_group(grp):
    """Return type: SecurityGroup / DirectoryRole / UnifiedGroup."""
    odata = grp.get("@odata.type", "")

    if "directoryRole" in odata:
        return "Directory Role"
    if "group" in odata:
        if grp.get("groupTypes") and "Unified" in grp["groupTypes"]:
            return "Microsoft 365 Group"
        return "Security Group"

    return "Unknown"


def main():
    parser = argparse.ArgumentParser(
        description="Get user permissions including groups, PIM, RBAC, and app roles."
    )
    parser.add_argument(
        "--subscription-id",
        type=str,
        default=None,
        help="Azure subscription ID to filter RBAC role assignments (optional)"
    )

    parser.add_argument(
        "--management-group-id",
        type=str,
        default=None,
        help="Azure management group ID to filter RBAC role assignments (optional)"
    )
    args = parser.parse_args()

    token = get_cli_token()
    me = get_signed_in_user(token)
    user_id = me["id"]
    user_upn = me["userPrincipalName"]

    print(f"\n=== User: {user_upn} ({user_id}) ===\n")

    groups = get_user_groups(user_id, token)
    active_pim = get_active_pim_assignments(user_id, token)
    eligible_pim = get_eligible_pim_roles(user_id, token)

    # Index PIM by roleDefinitionId / groupId
    active_pim_ids = {x["roleDefinitionId"] for x in active_pim}
    eligible_pim_ids = {x["roleDefinitionId"] for x in eligible_pim}

    results = []
    
    for g in sorted(groups, key=lambda x: x.get("displayName", "")):
        group_id = g["id"]
        name = g.get("displayName", group_id)
        print(f"Processing group: {name} ({group_id})")
        gtype = classify_group(g)
        app_roles = get_group_app_roles(group_id, token)
        rbac_roles = get_group_rbac_assignments(group_id, args.subscription_id, args.management_group_id)

        # Determine PIM-related info
        pim_active = []
        pim_eligible = []

        # Match PIM role definitions to this group's roleDefinitionId
        for ar in active_pim:
            if ar["principalId"] == user_id and ar["roleDefinitionId"] not in pim_active:
                pim_active.append(ar["roleDefinitionId"])

        for er in eligible_pim:
            if er["principalId"] == user_id and er["roleDefinitionId"] not in pim_eligible:
                pim_eligible.append(er["roleDefinitionId"])

        results.append({
            "groupName": name,
            "groupId": group_id,
            "type": gtype,
            "pimActive": pim_active,
            "pimEligible": pim_eligible,
            "rbac": rbac_roles,
            "appRoles": app_roles,
        })

    # -------- Display results --------
    print("=== Permissions Matrix ===\n")
    for r in results:
        print(f"\n--- {r['groupName']} ({r['type']}) ---")
        print(f"Object ID: {r['groupId']}")

        if r["pimActive"]:
            print(f"  PIM ACTIVE roles: {r['pimActive']}")
        if r["pimEligible"]:
            print(f"  PIM ELIGIBLE roles: {r['pimEligible']}")

        if r["rbac"]:
            print("  Azure RBAC Roles:")
            for ra in r["rbac"]:
                print(f"    - {ra['roleDefinitionName']} (scope: {ra['scope']})")

        if r["appRoles"]:
            print("  App Roles:")
            for a in r["appRoles"]:
                print(f"    - {a['resourceDisplayName']} : {a['appRoleId']}")

        print("")

    print("\n=== Done ===")


if __name__ == "__main__":
    main()

