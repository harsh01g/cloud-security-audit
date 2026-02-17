import boto3


def check_users_without_mfa():
    iam = boto3.client("iam")
    findings = []

    users = iam.list_users()["Users"]

    for user in users:
        username = user["UserName"]

        mfa_devices = iam.list_mfa_devices(UserName=username)["MFADevices"]

        if len(mfa_devices) == 0:
            findings.append({
                "User": username,
                "Issue": "IAM User without MFA",
                "Severity": "HIGH",
                "Description": "User does not have Multi-Factor Authentication enabled.",
		"Remediation": "Enable MFA for this IAM via AWS Console -> IAM -> Users -> Security Credentials"
            })

    return findings
