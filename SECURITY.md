# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities in **Cyber Wallfacer**.

Instead, report vulnerabilities privately via GitHub Security Advisories:
- https://github.com/kentzjh-cmd/cyber-wallfacer/security/advisories/new

Include:
- Description of the vulnerability and potential impact
- Minimal reproduction steps or proof-of-concept (redacted of any real credentials)
- Affected commit SHA or release version

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `main` / `0.1.x` | Yes |

## Operational Safety Boundaries

Cyber Wallfacer is strictly a **blue-team-first, white-box defensive tool**:
1. Collectors MUST use minimal read-only permissions and never mutate target cloud, WAF, host, or EDR state.
2. Active payload verification MUST execute only inside isolated sandboxes (`internal: true`, no internet egress).
3. Local `.env.local` credentials are never stored in `wallfacer.yaml`, graph nodes, or LLM prompts (`agentcore.Redactor`).
