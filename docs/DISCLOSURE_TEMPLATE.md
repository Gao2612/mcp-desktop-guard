# Responsible Vulnerability Disclosure Template (GHSA / Bug Bounty)

Use this checklist and template after manually verifying a static finding from `mcp-desktop-guard` on an open-source project.

## Pre-Submission Verification Checklist
- [ ] Confirmed the code path is reachable in a real runtime configuration (not dead code or test-only fixtures).
- [ ] Verified there is no upstream sanitizer, allowlist, or OS sandbox already blocking the impact.
- [ ] Checked `SECURITY.md` of the target repository for private reporting instructions (GitHub Security Advisory, security email, or huntr.com).
- [ ] Prepared a minimal, non-destructive proof of concept and a concrete defensive patch suggestion.

## Report Template

```markdown
### Summary
A [CWE-XX: Vulnerability Class] exists in `<file_path>` (lines X–Y) where [untrusted LLM output / MCP tool argument / renderer IPC input] reaches [sensitive sink] without [expected validation/isolation].

### Affected Component
- Repository / Version: `<owner/repo>` @ `<commit or tag>`
- File & Symbol: `<path/to/file.ts#L10-L25>`

### Security Impact
If a user processes untrusted external content (e.g., via Indirect Prompt Injection or malicious Markdown/URL), an attacker can [describe concrete impact: e.g., read arbitrary local files outside the configured workspace / execute arbitrary OS commands].

### Minimal Reproduction (Non-Destructive)
1. Configure `<target app / MCP server>` with default settings.
2. Provide the following benign test input: `<harmless proof such as reading a non-sensitive marker file or invoking a harmless command>`.
3. Observe that the boundary check is bypassed.

### Recommended Remediation
- [Concrete fix matching the project's architecture, e.g., replace `exec()` with `execFile(..., { shell: false })` and enforce allowlisted arguments.]
- Happy to open a private PR with unit tests once confirmed.
```
