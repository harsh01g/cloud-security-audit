# Cloud Security Audit Tool

A Python-based AWS security scanner that performs:

- Multi-region scanning
- IAM security checks
- S3 public access checks
- Security Group open port detection
- Risk scoring
- Drift detection
- JSON reporting
- CLI-based filtering

## Features

- Scan all AWS regions
- Filter by region
- Filter by service (iam, s3, ec2)
- Optional S3 report upload
- Professional JSON report output

## Usage

Scan everything:

python3 scanner.py

Scan specific region:

python3 scanner.py --region ap-south-1

Scan specific service:

python3 scanner.py --service iam

Disable S3 upload:

python3 scanner.py --no-upload

## Output

Generates:
- report.json
- Risk summary
- Drift detection report

## Author

Harsh Raj
