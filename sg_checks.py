import boto3


def check_open_security_groups(region):
    ec2 = boto3.client("ec2",region_name=region)
    findings = []

    response = ec2.describe_security_groups()

    for sg in response["SecurityGroups"]:
        sg_name = sg["GroupName"]
        sg_id = sg["GroupId"]

        for rule in sg["IpPermissions"]:

            # Sometimes ports can be None (skip those)
            if "FromPort" not in rule:
                continue

            port = rule["FromPort"]

            for ip in rule.get("IpRanges", []):
                if ip.get("CidrIp") == "0.0.0.0/0":

                    if port == 22 or port == 3389:
                        findings.append({
                            "Type": "Security Group",
                            "Name": sg_name,
                            "Port": port,
                            "Severity": "HIGH",
                            "Message": "Port open to the internet (0.0.0.0/0)",
			    "Remedation": "Restricted inbound traffic by modifying Security Groups rules to remove 0.0.0.0/0 access."
                        })

    return findings
