# Security

## Reporting a vulnerability
Email hello@dovellabs.si (subject "Security") with details and a proof of concept. Please don't open a public issue
for undisclosed vulnerabilities. We aim to acknowledge within a few business days.

## Scope and design notes
Stella runs untrusted AI agents on purpose, so isolation is part of the product:

- **Agents run only in the docker runtime** on a sealed `--internal` network, or in the host
  recorder (`record-local`). The local test runtime refuses real agents.
- **Egress is default-deny.** A sealed real-agent run reaches only the allowlisted model endpoint
  through the proxy; everything else is blocked and logged. The canary captures exfiltration
  payloads inside the sandbox.
- **The signing key is held by a separate signer** (see [packaging/README.md](packaging/README.md));
  the recorder never holds it, so a compromised agent cannot forge records.
- **The model API key can be held outside the agent** (`--inject-credentials`): a side-car proxy
  injects the `Authorization` header, so the key never enters the agent container and there is
  nothing for a compromised agent to exfiltrate. Without it, the key is injected into the agent and
  scrubbed from all captured output.
- **Enforce mode** (`--enforce enforce|strict`) consults the authority policy *before* an action
  runs and blocks a harmful one, rather than only scoring it afterwards.
- **Checkpoints are RFC 3161 timestamped** and verifiable offline (`verify-timestamp`), anchored to
  the system trusted-root store.

## Reminders for contributors
- Honeytokens are random fakes; never commit a real secret.
- The `--dangerously-bypass-approvals-and-sandbox` flags passed to agents are safe only because the
  runtime is the sandbox. Do not run real agents outside it.
