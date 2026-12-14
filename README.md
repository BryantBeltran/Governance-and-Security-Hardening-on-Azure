# Lab 05: Governance and Security Hardening on Azure

![Azure](https://img.shields.io/badge/Microsoft_Azure-0078D4?style=flat&logo=microsoftazure&logoColor=white)
![Framework](https://img.shields.io/badge/Framework-NIST_CSF_2.0-darkblue)

[Lab 05 Walkthrough Video](https://www.loom.com/share/9196ab3fb6c546bab79c51a54b7eb84b)

Without governance, anyone on a team can grant access, deploy oversized servers, and run up costs that go unnoticed until the invoice arrives. This lab sets up and tests three Azure controls that prevent or catch those problems:

| Question | Control | What I configured |
|---|---|---|
| Who can do what? | Role-based access control (RBAC) | A test user with view-only (Reader) access to one resource group |
| What can be deployed? | Azure Policy | A rule that blocks all but two small virtual machine (VM) sizes |
| Who finds out when spending rises? | Cost Management budget | A $50 monthly budget with email alerts |

**Contents:** [How It Works](#how-it-works) · [Prerequisites](#prerequisites) · [Portal Setup](#setup-azure-portal) · [CLI Setup](#setup-azure-cli) · [Validation](#validation) · [NIST Mapping](#nist-csf-20-mapping) · [Limitations](#limitations-and-improvements) · [Troubleshooting](#troubleshooting) · [Cleanup](#cleanup)

---

## How It Works

```mermaid
flowchart LR
    req["Deployment request"] --> authn{"Entra ID<br/>Who are you?"}
    authn -->|"Not signed in"| d1["401 Unauthorized"]
    authn -->|"Signed in"| rbac{"RBAC<br/>Are you allowed<br/>to do this here?"}
    rbac -->|"No"| d2["403 AuthorizationFailed"]
    rbac -->|"Yes"| pol{"Azure Policy<br/>Is this configuration<br/>allowed?"}
    pol -->|"No"| d3["RequestDisallowedByPolicy"]
    pol -->|"Yes"| created["Resource created"]
    created --> cost["Cost data<br/>(hours of delay)"]
    cost --> bud{"Budget<br/>Threshold crossed?"}
    bud -->|"Yes"| alert["Email alert"]
```

* **RBAC** combines a user, a role, and a scope (where the role applies). New users have no access to Azure resources until a role is assigned.
* **Azure Policy** checks the configuration, no matter who is deploying. Even an Owner's request is blocked if it breaks the rule.
* **Budgets** only send alerts; they never stop spending. An *Actual* alert fires after the money is spent. A *Forecasted* alert fires when the current trend is expected to exceed the budget.

All three controls are assigned to a single resource group. They cover everything inside it and nothing else in the subscription.

---

## Prerequisites

* An Azure subscription where you have the **Owner** role
* Permission to create users in Microsoft Entra ID (**User Administrator** or higher)
* A private browser window for signing in as the test user

Replace `<yourname>` and `<yourtenant>` with your own values throughout.

---

## Setup: Azure Portal

### Phase 1: Create the resource group

1. Go to **Resource groups** → **+ Create**.
2. Name it `rg-lab05-gov-<yourname>` and select the **East US** region.
3. Select **Review + create** → **Create**.

### Phase 2: Create a user and assign the Reader role

**Create the user**

1. Go to **Microsoft Entra ID** → **Users** → **+ New user** → **Create new user**.
2. User principal name: `junior-dev-<yourname>`. Display name: `Junior Developer`.
3. Copy the auto-generated password. The user must change it at first sign-in.
4. Select **Review + create** → **Create**.

**Assign the role**

1. Open the resource group → **Access control (IAM)** → **+ Add** → **Add role assignment**.
2. Select the **Reader** role → **Next**.
3. Choose **+ Select members** → **Junior Developer** → **Select**.
4. Select **Review + assign** twice.

### Phase 3: Test the Reader role

1. In a private window, sign in to the [Azure Portal](https://portal.azure.com) as the Junior Developer. Set a new password and register multifactor authentication (MFA) when prompted.
2. Open **Resource groups**.
   **Expected:** only `rg-lab05-gov-<yourname>` is listed.
3. Open the group, select **+ Create** → **Storage account**, fill in any values, and select **Review + create**.
   **Expected:** validation fails with **AuthorizationFailed** or a message that you do not have permission.

### Phase 4: Assign the VM size policy

1. Go to **Policy** → **Authoring** → **Assignments** → **Assign policy**.
2. On **Basics**, set:
   * Scope: your subscription → `rg-lab05-gov-<yourname>`
   * Policy definition: **Allowed virtual machine size SKUs**
   * Assignment name: `Restrict-VM-Sizes`
3. On **Parameters**, uncheck "Only show parameters that need input or review", then set **Allowed Size SKUs** to `Standard_B1s` and `Standard_B1ms`.
4. Select **Review + create** → **Create**.

Allow up to 30 minutes for the policy to take effect.

### Phase 5: Test the policy

Test both an unapproved and an approved size. A policy that blocks everything is as broken as one that blocks nothing.

1. In the resource group, select **+ Create** → **Virtual machine**.
2. Name it `vm-policy-test`, choose an Ubuntu Server image and size **Standard_D2s_v3**, then select **Review + create**.
   **Expected:** "Validation failed", with `Restrict-VM-Sizes` named in the details.
3. Change the size to **Standard_B1s** and select **Review + create**.
   **Expected:** validation passes. **Do not select Create**; the VM is not needed and would cost money.

### Phase 6: Create a budget with alerts

1. Open the resource group → **Cost Management** → **Budgets** → **+ Add**.
2. Enter the budget details:

   | Field | Value |
   |---|---|
   | Name | `Monthly-Lab-Budget` |
   | Reset period | Billing month |
   | Expiration date | One year from today |
   | Amount | $50 |

3. Add two alert conditions:

   | Type | % of budget | Triggers when |
   |---|---|---|
   | Actual | 80 | $40 has been spent this month |
   | Forecasted | 100 | Spending is projected to pass $50 by month end |

4. Enter your email address as the alert recipient and select **Create**.

---

## Setup: Azure CLI

This script replaces Phases 1, 2, 4, and 6. Run the tests in Phases 3 and 5 afterward.

```bash
#!/usr/bin/env bash
set -euo pipefail

NAME="<yourname>"
ALERT_EMAIL="<you@example.com>"
LOCATION="eastus"
RG="rg-lab05-gov-${NAME}"

SUB_ID="$(az account show --query id -o tsv)"

# Phase 1: Resource group
RG_ID="$(az group create -n "$RG" -l "$LOCATION" --query id -o tsv)"

# Phase 2: Test user with a random temporary password, forced to change at first sign in
DOMAIN="$(az rest --method get --url https://graph.microsoft.com/v1.0/domains \
  --query "value[?isDefault].id | [0]" -o tsv)"
UPN="junior-dev-${NAME}@${DOMAIN}"
TEMP_PWD="$(openssl rand -base64 18)Aa1!"

USER_ID="$(az ad user create \
  --display-name "Junior Developer" \
  --user-principal-name "$UPN" \
  --password "$TEMP_PWD" \
  --force-change-password-next-sign-in true \
  --query id -o tsv)"

echo "Temporary password for ${UPN} (share once, securely): ${TEMP_PWD}"
unset TEMP_PWD

az role assignment create \
  --assignee-object-id "$USER_ID" --assignee-principal-type User \
  --role "Reader" --scope "$RG_ID" --output none

# Phase 4: Policy assignment, looked up by display name instead of a hardcoded ID
POLICY_DEF="$(az policy definition list \
  --query "[?displayName=='Allowed virtual machine size SKUs'].name | [0]" -o tsv)"

az policy assignment create \
  --name "Restrict-VM-Sizes" \
  --display-name "Restrict-VM-Sizes" \
  --policy "$POLICY_DEF" \
  --scope "$RG_ID" \
  --params '{"listOfAllowedSKUs": {"value": ["Standard_B1s", "Standard_B1ms"]}}' \
  --output none

# Phase 6: Budget with two alert conditions (REST API supports both alert types)
START="$(date +%Y-%m-01)"
END="$(date -d "${START} +1 year" +%Y-%m-01)"

az rest --method put \
  --url "https://management.azure.com${RG_ID}/providers/Microsoft.Consumption/budgets/Monthly-Lab-Budget?api-version=2023-05-01" \
  --body "{
    \"properties\": {
      \"category\": \"Cost\",
      \"amount\": 50,
      \"timeGrain\": \"Monthly\",
      \"timePeriod\": { \"startDate\": \"${START}T00:00:00Z\", \"endDate\": \"${END}T00:00:00Z\" },
      \"notifications\": {
        \"actual80\": {
          \"enabled\": true, \"operator\": \"GreaterThanOrEqualTo\", \"threshold\": 80,
          \"thresholdType\": \"Actual\", \"contactEmails\": [\"${ALERT_EMAIL}\"]
        },
        \"forecast100\": {
          \"enabled\": true, \"operator\": \"GreaterThan\", \"threshold\": 100,
          \"thresholdType\": \"Forecasted\", \"contactEmails\": [\"${ALERT_EMAIL}\"]
        }
      }
    }
  }" --output none

echo "Done. Allow up to 30 minutes before testing the policy."
```

> **Note:** `date -d` works in Azure Cloud Shell and Linux. On macOS, install `coreutils` and use `gdate`, or set the dates by hand.

---

## Validation

Along with the tests in Phases 3 and 5, confirm that each control exists:

| Control | Check | Expected result |
|---|---|---|
| User | `az ad user show --id <upn>` | Junior Developer is returned |
| Role | `az role assignment list --scope <rg-id> --assignee <upn> -o table` | One **Reader** assignment on the resource group |
| Policy | `az policy assignment show -n Restrict-VM-Sizes --scope <rg-id>` | Both allowed VM sizes are listed |
| Budget | Resource group → **Budgets** | `Monthly-Lab-Budget`, $50, with both alerts |

`<upn>` is the test user's full sign-in name, and `<rg-id>` is the resource group's full ID (`az group show -n <name> --query id -o tsv`).

---

## NIST CSF 2.0 Mapping

The NIST Cybersecurity Framework (CSF) groups security work into six functions. This lab touches each one, though Respond and Recover only lightly.

| Function | Category | In this lab |
|---|---|---|
| **Govern** | GV.RR, GV.PO | Deciding who gets which role and which VM sizes are allowed |
| **Identify** | ID.AM | Grouping resources and tracking the test user's identity |
| **Protect** | PR.AA, PR.PS | Enforcing the Reader role, MFA, and the VM size policy |
| **Detect** | DE.CM | Alerting on actual and forecasted spending |
| **Respond** | RS.MA | Investigating an alert in Cost Analysis and removing the cause |
| **Recover** | RC.RP | Returning the environment to its original state through cleanup |

---

## Limitations and Improvements

This setup is sized for a lab. In production, I would address these gaps:

| Gap | Risk | Improvement |
|---|---|---|
| The admin account always has Owner rights | **Medium.** If compromised, it can remove every control here. | Grant Owner only when needed, for a limited time, with Privileged Identity Management (PIM). |
| Owners can remove or exempt policies | **Medium.** A blocked deployment can be retried once the policy is gone. | Limit who can change policies, and alert on policy changes in the Activity Log. |
| Role changes trigger no alert | **Medium.** An attacker could grant themselves lasting access unnoticed. | Add an Activity Log alert on `Microsoft.Authorization/roleAssignments/write`. |
| The policy covers one resource group | **Medium.** Any VM size can be deployed elsewhere. | Assign the policy to the subscription or a management group. |
| Cost data is hours behind | **Medium.** Misuse may go unseen for hours. | Add cost anomaly alerts and Activity Log alerts on new resources. |
| Only VM size is restricted | **Low.** Other settings are unchecked. | Add policies for allowed locations and required tags. |
| Alerts go to one inbox | **Low.** A missed email means a missed alert. | Send alerts to a team list, Teams, or Slack through an action group. |

Next, I plan to manage this setup in Terraform and create a custom role that can start and stop VMs but not create them.

---

## Troubleshooting

| Problem | Likely cause | Fix |
|---|---|---|
| Junior Developer can create resources | An extra role, or a role assigned at the wrong scope | Check **IAM → Role assignments** on the resource group and subscription. Remove anything above Reader. |
| `Standard_D2s_v3` passes validation | The policy is not active yet | Wait up to 30 minutes, then confirm the policy is assigned to the resource group. |
| Policy definition not found | Search term does not match | Search for `virtual machine size` and choose the built-in definition for allowed SKUs. |
| Budgets missing from the resource group menu | Not shown for some subscription types | Open **Cost Management + Billing** → **Budgets** and set the scope to the resource group. |
| Budget creation fails with a permissions error | Missing cost management rights | Use an account with Owner, Contributor, or **Cost Management Contributor** at that scope. |
| Test user is asked to set up an authenticator app | The tenant requires MFA | Complete the setup. This is expected. |
| `az ad user create` fails with `Insufficient privileges` | Your account cannot create users | Use an account with User Administrator or higher. |

---

## Cleanup

> **Warning:** A deleted resource group cannot be recovered. A deleted user can be restored from Entra ID for 30 days.

```bash
# Delete the resource group, including its role assignment, policy assignment, and budget
az group delete --name "rg-lab05-gov-<yourname>" --yes

# Delete the test user
az ad user delete --id "junior-dev-<yourname>@<yourtenant>.onmicrosoft.com"

# Verify
az group exists -n "rg-lab05-gov-<yourname>"                                      # false
az ad user list --filter "startswith(userPrincipalName,'junior-dev-')" -o table   # empty
```

---

## References

* [Azure RBAC overview](https://learn.microsoft.com/azure/role-based-access-control/overview)
* [Azure Policy overview](https://learn.microsoft.com/azure/governance/policy/overview)
* [Azure Policy effects](https://learn.microsoft.com/azure/governance/policy/concepts/effect-basics)
* [Create and manage budgets](https://learn.microsoft.com/azure/cost-management-billing/costs/tutorial-acm-create-budgets)
* [NIST Cybersecurity Framework 2.0](https://www.nist.gov/cyberframework)
* [Microsoft Entra Privileged Identity Management](https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-configure)
