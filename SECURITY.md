# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities privately through the [private vulnerability reporting form](https://github.com/0xmichalis/domainor/security/advisories/new). Do not open a public issue, pull request or discussion for a suspected vulnerability.

Include the affected version or commit, the configuration needed to reproduce the issue with secrets and tokens removed, the observed and expected behavior, and the impact.

## Supported versions

Security fixes go to the current `main` branch and the signed image built from it. The image tag is `sha-` followed by the full commit hash. `latest` tracks a verified `main` build. [Verify an image with Cosign](docs/operations.md#container).

## Scope

Domainor monitors domains’ public security configuration. Report vulnerabilities that let Domainor report a clean result despite drift, leak configured tokens, or send requests to non-public addresses. Send findings in third-party services to the operators of those services.
