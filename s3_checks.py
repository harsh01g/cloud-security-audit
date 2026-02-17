import boto3


def check_public_buckets(region):
    s3 = boto3.client("s3",region_name=region)
    findings = []

    buckets = s3.list_buckets()["Buckets"]

    for bucket in buckets:
        bucket_name = bucket["Name"]

        try:
            acl = s3.get_bucket_acl(Bucket=bucket_name)

            for grant in acl["Grants"]:
                grantee = grant.get("Grantee", {})
                uri = grantee.get("URI", "")

                if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                    findings.append({
                        "Bucket": bucket_name,
                        "Issue": "Public S3 Bucket",
                        "Severity": "HIGH",
                        "Description": "Bucket is publicly accessible and may expose sensitive data.",
			"Remediation": "Disable public access by enabling 'Block Public Access' in s3 bucket setting."
                    })

        except Exception as e:
            print(f"Error checking bucket {bucket_name}: {e}")

    return findings
