# Security Policy

AuthZ Spring Boot Starter enforces authorization decisions. We take reports about it seriously and appreciate responsible disclosure.

## Supported Versions

Security fixes are released for the latest published minor version.

| Version | Supported |
|---|---|
| 0.2.x | Yes |
| < 0.2 | No |

## Reporting a Vulnerability

**Please do not open a public issue, discussion or pull request for a security problem.**

Report it privately through GitHub:

1. Open the [Security tab](https://github.com/big-acl/authz-spring-boot-starter/security) of this repository.
2. Click **Report a vulnerability**.
3. Describe the problem, the affected version and module, and the steps to reproduce it. A minimal project or test is the most helpful.

Only the maintainers can see the report.

## What to Expect

- An acknowledgement within 7 days.
- An assessment and, if the report is confirmed, a fix in a new release. We will keep you informed and agree on a disclosure date with you.
- Credit in the release notes and the security advisory, unless you prefer to stay anonymous.

## Scope

In scope: anything that lets a caller obtain access that the Policy Decision Point did not grant, or that changes the request sent to the PDP. For example an authorization bypass, a decision served to the wrong subject or resource, an unintended fail-open, or a leak of PDP credentials.

Out of scope:

- Vulnerabilities in a PDP itself (Open Policy Agent, Amazon Verified Permissions, an AuthZEN PDP) or in the policies you write: report those to their vendors.
- The behaviour documented for `authz.fail-closed=false`, which grants access when the PDP cannot be reached.
- `authz-sample-app`, which is a demonstration with hard-coded users and is not meant to be deployed.
