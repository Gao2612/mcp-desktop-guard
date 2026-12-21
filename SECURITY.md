# Security Policy

## Scope and Defensive Purpose

`mcp-desktop-guard` is strictly a **defensive static analysis tool** designed to help developers, maintainers, and security engineers identify insecure configurations and common vulnerability patterns in Electron-based AI desktop clients, MCP servers, and local AI plugins.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in `mcp-desktop-guard` itself (for example, a parser ReDoS, path handling issue, or report injection bug), please report it responsibly:

1. **Preferred**: Use GitHub's private **Security Advisories** feature (`Security` -> `Advisories` -> `Report a vulnerability`) in this repository.
2. Please include:
   - Affected version and Node.js runtime
   - Minimal reproduction input or file snippet
   - Expected vs. actual behavior and impact assessment

We aim to acknowledge reports within **72 hours** and coordinate a fix before any public disclosure.

## Responsible Disclosure Policy

When using `mcp-desktop-guard` to audit third-party open-source projects:
- Only scan repositories you own or have permission to inspect (such as public open-source code).
- Manually verify every static finding to eliminate false positives before contacting maintainers.
- Always report confirmed issues privately via GitHub Security Advisories (GHSA) or the project's documented security channel.
