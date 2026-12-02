# Security

`pinned_http` is security code: a bug in it can let an attacker read an app's traffic. Reports are welcome and taken seriously.

## Reporting a vulnerability

Please report privately through GitHub: **[Report a vulnerability](https://github.com/brahim-guaali/pinned_http/security/advisories/new)**. Do not open a public issue.

Include the version, the platform (Android, iOS, macOS, Linux, Windows), and the smallest setup that shows the problem. You will get an answer within 7 days. Fixes are released as a patch version with an advisory that credits you, unless you prefer otherwise.

## Supported versions

The latest minor version gets security fixes.

## Scope

In scope: any way to complete a request to a pinned host without a matching pin, a wrong pin computed for a certificate, or a pin check that can be skipped (redirects, proxies, connection reuse, races).

Out of scope: attacks that need control of the device (root, jailbreak, hooking the running app). Pinning does not protect against those; see the README.
