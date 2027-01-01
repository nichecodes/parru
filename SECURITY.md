# Security

Parru 0.1.0a1 is experimental. This alpha has unresolved test failures
and has not completed an independent security audit. Do not use it to isolate
hostile code, process sensitive data or grant access to production services.

## Complete guest compromise

Design the application assuming guest code can inspect and change its entire
interpreter, memory, writable files and linked extensions. The host is responsible
for checking every request. Keep authorization, credentials and decisions about
external effects on the host. Treat returned text, files and tool calls as
untrusted input.

Use disposable sessions and synthetic data for development. Keep network access
disabled unless a specific test needs it. Only stage trusted guest builds and
libraries. A successful build or a passing unit test does not establish isolation.

## Reporting a vulnerability

Use the repository’s **Security** tab to submit a private vulnerability report.
Include the version, platform, expected behavior and a minimal reproduction
without credentials. Avoid sharing sensitive details in a public issue.
