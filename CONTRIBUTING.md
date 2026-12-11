# Contributing

Issues and pull requests are welcome. Security problems go through [SECURITY.md](SECURITY.md) instead.

## Build and test

You need macOS 12 or later, the Xcode Command Line Tools and Node.js (the test suite uses it).

```bash
bash tests/run.sh
```

The test build fakes Touch ID and the clock and works in a temporary folder, so it does not touch your real setup. If Passkey is installed on your Mac and an agent is doing the work, it cannot change the installed copy; run `./install.sh` yourself to update it.

## Rules for changes

- The guard is one Swift file, `src/passkey.swift`, with no dependencies outside the system frameworks. Keep it that way.
- Add a test to `tests/run.sh` for every change in what is blocked, asked or allowed.
- A change may not make a built-in guard rule, a `block` rule or config approval weaker without saying so clearly in the pull request.
- Run the shipped release from a tag, not from a pull request branch.

By sending a pull request you agree that your contribution is licensed under Apache-2.0.
