# Changelog

## 1.1

Passkey for AI is now free and open source under Apache-2.0. Team, the hosted service, is the only paid plan.

- Every preset (`stripe`, `git`, `publish`, `shell-danger`) and your own rules run without a license.
- **Check this when you upgrade.** If your approved config lists a preset or custom rule that the old free plan left switched off, it now runs: some commands that passed before will ask for Touch ID or be blocked. Passkey enforces exactly what your config lists. Run `passkey status` to see it, and edit `config.json` then `passkey approve` to change it.
- An old Pro `license.json` is no longer read. You can delete it.
- `passkey license install` is no longer needed. Team licenses still arrive with `passkey team sync`.

## 1.0

First release.
