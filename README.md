# xplorr-scan

A GitHub Action that finds security problems in infrastructure code: Terraform, Dockerfiles, Kubernetes manifests, Helm charts and CloudFormation. It runs on your own runner.

It uses [Trivy](https://github.com/aquasecurity/trivy), unchanged, at a pinned version that is checked against its SHA-256 before it runs. This repository holds only the steps around it: the pinned download, one entry per problem instead of one per copy, and the report.

You can use it with or without [Xplorr](https://xplorr.io).

## Without Xplorr

The result is written to the job summary. No account is needed.

```yaml
name: Xplorr scan

on: [push, pull_request]

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: Xplorrio/xplorr-scan@v0.1.0
```

## With Xplorr

Problems appear under Security, Findings, next to those in your cloud accounts, and close on their own once the code is fixed.

1. Connect your GitHub organization in Xplorr, under Cost Sources.
2. Open Security, Coverage and download the workflow. Your connection id is already in it.
3. Save it as `.github/workflows/xplorr-scan.yml` on the default branch.

```yaml
name: Xplorr scan

on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: "41 3 * * *"
  workflow_dispatch:

permissions:
  contents: read
  id-token: write

jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: Xplorrio/xplorr-scan@v0.1.0
        with:
          connection-id: your-connection-id
```

There is no token to store. The workflow signs in with GitHub OIDC, which proves to Xplorr which repository is reporting. Xplorr accepts reports from the default branch only, so a pull request gets the job summary and sends nothing.

## What is sent

Nothing, unless you set `connection-id`. Then, for each problem: the rule, its title, severity, advice and documentation link, and the file, line and resource name (for example `aws_s3_bucket.logs`). Lines of your code are never sent. The names of `count` and `for_each` copies are removed.

Trivy downloads its rules from its public registry. Its usage data is turned off.

## Inputs

| Input | Default | |
|---|---|---|
| `connection-id` | empty | Your GitHub connection in Xplorr |
| `xplorr-url` | `https://console.xplorr.io` | Address of the Xplorr console |

## Ignore a problem

Put a comment on the line above the resource, with the rule from the report:

```hcl
#trivy:ignore:AWS-0107
resource "aws_security_group_rule" "public" {
```

Or list rules in a `.trivyignore` file at the root of the repository.

## Good to know

- Needs a Linux runner, x64 or arm64, with `node` 18 or newer. GitHub hosted runners have it.
- It never fails a build because of what it finds. It fails when the scan or the report itself does not work.
- A problem inside a downloaded Terraform module is reported at the `module` block that calls it.
- Xplorr stores up to 1,000 problems per repository, worst first. While a list is longer than that, fixed ones stay open in Xplorr.
- A clean result is not proof that everything is safe. Trivy knows many AWS and Azure settings and fewer for Google Cloud.
- To pin the action itself, use the full commit SHA of the release instead of the tag.

## License

Apache License 2.0. Trivy is made by Aqua Security, under the same license, and is downloaded from its own releases.
