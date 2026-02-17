import json
import boto3
import argparse
import os
from datetime import datetime

from s3_checks import check_public_buckets
from iam_checks import check_users_without_mfa
from sg_checks import check_open_security_groups
from s3_encryption_check import check_s3_encryption


def main(args):
    print("\n--- Cloud Security Scan Started ---\n")

    ec2 = boto3.client("ec2")
    regions_response = ec2.describe_regions()
    all_regions = [region["RegionName"] for region in regions_response["Regions"]]

    # Apply region filter
    if args.region:
        if args.region in all_regions:
            regions = [args.region]
        else:
            print("Invalid region specified.")
            return
    else:
        regions = all_regions

    print("Regions to scan:", regions)

    all_findings = []

    # -------------------------
    # IAM (Global Service)
    # -------------------------
    if not args.service or args.service == "iam":
        try:
            iam_findings = check_users_without_mfa() or []
            for finding in iam_findings:
                finding["Region"] = "global"
            all_findings.extend(iam_findings)
        except Exception as e:
            print("IAM scan failed:", str(e))

    # -------------------------
    # Regional Services
    # -------------------------
    for region in regions:
        print(f"\nScanning region: {region}")

        try:
            region_findings = []

            # S3 checks
            if not args.service or args.service == "s3":
                s3_findings = check_public_buckets(region) or []
                s3_encryption_findings = check_s3_encryption(region) or []
                region_findings.extend(s3_findings)
                region_findings.extend(s3_encryption_findings)

            # EC2 / Security Group checks
            if not args.service or args.service == "ec2":
                sg_findings = check_open_security_groups(region) or []
                region_findings.extend(sg_findings)

            for finding in region_findings:
                finding["Region"] = region

            all_findings.extend(region_findings)

        except Exception as e:
            print(f"Scan failed in region {region}: {str(e)}")

    # -------------------------
    # Print Findings
    # -------------------------
    if not all_findings:
        print("No critical issues found ✅")
    elif not args.summary:
        for finding in all_findings:
            print("Issue Found:")
	    print(f"Service: {finding.get('Service','N/A')}")
	    print(f"Region: {finding.get('Region', 'N/A')}")
	    print(f"Serverity: {finding.get('Severity')}")
	    print(f"Issue: {finding.get('Issue')}")
            print("-" * 50)

    # -------------------------
    # Risk Scoring
    # -------------------------
    high_count = 0
    medium_count = 0
    low_count = 0

    for finding in all_findings:
        severity = finding.get("Severity")
        if severity == "HIGH":
            high_count += 1
        elif severity == "MEDIUM":
            medium_count += 1
        elif severity == "LOW":
            low_count += 1

    risk_score = (high_count * 10) + (medium_count * 5) + (low_count * 2)

    if risk_score == 0:
        security_level = "Secure"
    elif risk_score <= 10:
        security_level = "Low Risk"
    elif risk_score <= 20:
        security_level = "Moderate Risk"
    elif risk_score <= 30:
        security_level = "High Risk"
    else:
        security_level = "Critical Risk"

    print("\n--- Risk Summary ---")
    print("High:", high_count)
    print("Medium:", medium_count)
    print("Low:", low_count)
    print("Overall Risk Score:", risk_score)
    print("Security Level:", security_level)

    # -------------------------
    # Drift Detection
    # -------------------------
    previous_findings = []

    if os.path.exists("report.json"):
        try:
            with open("report.json", "r") as old_file:
                old_data = json.load(old_file)
                previous_findings = old_data.get("Findings", [])
        except:
            previous_findings = []

    new_issues = [f for f in all_findings if f not in previous_findings]
    fixed_issues = [f for f in previous_findings if f not in all_findings]

    print("\n--- Drift Detection ---")
    print("New Issues:", len(new_issues))
    print("Fixed Issues:", len(fixed_issues))

    # -------------------------
    # Create Report Structure
    # -------------------------
    report_data = {
        "ScanInfo": {
            "RegionsScanned": regions,
            "Timestamp": datetime.utcnow().isoformat(),
            "TotalFindings": len(all_findings)
        },
        "RiskSummary": {
            "High": high_count,
            "Medium": medium_count,
            "Low": low_count,
            "Score": risk_score,
            "SecurityLevel": security_level
        },
        "DriftDetection": {
            "NewIssues": len(new_issues),
            "FixedIssues": len(fixed_issues)
        },
        "Findings": all_findings
    }

    # Save locally
    with open("report.json", "w") as file:
        json.dump(report_data, file, indent=4)

    print("\nProfessional report saved as report.json")

    # Optional JSON output
    if args.json:
        print("\n--- JSON Report ---\n")
        print(json.dumps(report_data, indent=4))

    # Optional S3 upload
    if not args.no_upload:
        try:
            s3 = boto3.client("s3")
            bucket_name = "cloud-security-audit-reports-082291634832"

            timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
            s3_filename = f"report_{timestamp}.json"

            s3.upload_file("report.json", bucket_name, s3_filename)

            print(f"\nReport successfully uploaded to S3 bucket: {bucket_name}")
            print(f"S3 Object Name: {s3_filename}")

        except Exception as e:
            print("\nFailed to upload report to S3.")
            print("Error:", str(e))


# -------------------------
# CLI Entry Point
# -------------------------
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Enterprise Cloud Security Audit Tool")

    parser.add_argument("--summary", action="store_true", help="Show only risk summary")
    parser.add_argument("--json", action="store_true", help="Print JSON report")
    parser.add_argument("--no-upload", action="store_true", help="Disable S3 upload")

    parser.add_argument("--region", type=str, help="Scan specific AWS region")
    parser.add_argument("--service", type=str, choices=["iam", "s3", "ec2"],
                        help="Scan specific AWS service")

    args = parser.parse_args()

    main(args)
