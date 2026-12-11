# Security

Passkey for AI is a guard between a coding agent and your Mac, so a way around it matters.

## Report a problem

Use GitHub private vulnerability reporting: open the **Security** tab of [shreyvaughn/passkey-for-ai](https://github.com/shreyvaughn/passkey-for-ai/security) and choose **Report a vulnerability**. Please do not open a public issue for a bypass.

Include the version (`passkeyVersion` in `src/passkey.swift`), your macOS version, the config you used and the exact tool call that got through. A test case in the style of `tests/run.sh` is the fastest way to a fix.

The hosted Team service at passkeyforai.com can be reported the same way. Do not test against other people's teams or data.

## What counts

- A tool call that a `block` rule or the built-in guard should stop, and does not.
- A way for an agent to approve its own Touch ID prompt, loosen an approved config or read the passkey secrets.

The README section "Security model" lists the known limits. Passkey is not a sandbox: a same-user process in a normal install can get around it, and `--hardened` is the stronger setup.
