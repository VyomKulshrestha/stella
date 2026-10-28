# Deploying the signer as a separate user

The signing key must not be readable by the process that runs the agent, or a compromised agent
could forge the record. The recorder asks a separate signer for signatures over a socket; the key
stays with the signer.

## One machine, two users

1. As the **signer user** (e.g. `bbx-signer`):
   ```bash
   mkdir -p ~/.config/blackbox ~/.config/systemd/user
   blackbox keygen --out ~/.config/blackbox/signer      # signer (0600) + signer.pub
   cp packaging/blackbox-signer.service ~/.config/systemd/user/
   systemctl --user enable --now blackbox-signer
   loginctl enable-linger bbx-signer                     # start at boot without a login
   ```
   The socket is at `$XDG_RUNTIME_DIR/blackbox/signer.sock`. Grant the recorder's user group
   connect access to the socket directory; keep `~/.config/blackbox/signer` mode 600.

2. As the **developer / CI user** (runs the agent), with the signer's public key copied over:
   ```bash
   blackbox record-local \
     --signer-socket /run/user/<signer-uid>/blackbox/signer.sock \
     --pub signer.pub \
     --tsa http://timestamp.digicert.com \
     --workspace ./project -- claude -p "do the task"
   ```

The recorder never reads the private key; it only receives signatures. Each checkpoint is also
RFC 3161 timestamped, and `blackbox verify-timestamp <recording>` checks the token.

## Notes
- AF_UNIX sockets are required, so the signer runs on Linux or macOS (not native Windows).
- For CI, run the signer as a sidecar service account and mount the socket into the job.
