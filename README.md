# xplorr-scan

A GitHub Action that finds security problems in your code. It runs on your own runner.

| | Covers | Found by |
|---|---|---|
| Infrastructure code | Terraform, Dockerfiles, Kubernetes manifests, Helm charts, CloudFormation | [Trivy](https://github.com/aquasecurity/trivy) and its rules |
| Application code | JavaScript, TypeScript, Python, Java, Go | [Opengrep](https://github.com/opengrep/opengrep) and the rules in [`rules/code.yml`](rules/code.yml) |

Both tools are used unchanged, at a pinned version that is checked against its SHA-256 before it runs. This repository holds the steps around them, the application code rules, and the report.

## What the application code rules look for

They follow data from a web request to a call where it does harm: SQL injection, shell commands, `eval` and unsafe object loading, file paths, server side requests and open redirects. A query with parameters or a request to a fixed host is not reported. One more rule reports Python queries built with text formatting.

The list is short on purpose. A rule is added only when it finds real problems without burying them, and each has a bad and a safe example in [`test/code`](test/code). Data is followed inside one file, not from file to file.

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
      - uses: Xplorrio/xplorr-scan@v0.2.0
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
      - uses: Xplorrio/xplorr-scan@v0.2.0
        with:
          connection-id: your-connection-id
```

There is no token to store. The workflow signs in with GitHub OIDC, which proves to Xplorr which repository is reporting. Xplorr accepts reports from the default branch only, so a pull request gets the job summary and sends nothing.

## What is sent

Nothing, unless you set `connection-id`. Then, for each problem: the rule, its title, severity, advice and documentation link, and the file, lines and resource name (for example `aws_s3_bucket.logs`). Lines of your code are never sent. The names of `count` and `for_each` copies are removed.

Trivy downloads its rules from its public registry. Its usage data is turned off, and so is Opengrep's version check.

## Inputs

| Input | Default | |
|---|---|---|
| `connection-id` | empty | Your GitHub connection in Xplorr |
| `xplorr-url` | `https://console.xplorr.io` | Address of the Xplorr console |
| `code` | `true` | Set to `false` to scan infrastructure code only |

## Ignore a problem

In application code, end the line with a comment that names the rule from the report:

```js
await db.query(sql); // nosemgrep: js-sql-injection
```

In infrastructure code, put a comment on the line above the resource:

```hcl
#trivy:ignore:AWS-0107
resource "aws_security_group_rule" "public" {
```

Or list infrastructure rules in a `.trivyignore` file at the root of the repository.

## Good to know

- Needs a Linux runner, x64 or arm64, with `node` 18 or newer. GitHub hosted runners have it.
- It never fails a build because of what it finds. It fails when the scan or the report itself does not work.
- A problem inside a downloaded Terraform module is reported at the `module` block that calls it.
- Application code in `test`, `tests`, `__tests__`, `vendor` and `node_modules` folders is left out, and so are `*.test.*` and minified files.
- Xplorr stores up to 1,000 problems of each kind per repository, worst first. While a list is longer than that, fixed ones stay open in Xplorr.
- A clean result is not proof that everything is safe. The application code rules cover the most common ways in, not every kind of bug. Trivy knows many AWS and Azure settings and fewer for Google Cloud.
- To pin the action itself, use the full commit SHA of the release instead of the tag.

## License

Apache License 2.0. Trivy is made by Aqua Security under the same license. Opengrep is made by its contributors under the LGPL 2.1. Both are downloaded from their own releases. The application code rules were written for this repository.
