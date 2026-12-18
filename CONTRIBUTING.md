# Contributing to Lynhold

Thank you for your interest. Lynhold is in development and version 0.1 has not been released yet, so the code changes quickly.

## Before you start

- For a bug, open an issue with the steps to reproduce it. For a security problem, follow [SECURITY.md](SECURITY.md) instead.
- For a new feature or a larger change, open an issue first and describe the problem it solves. The design decisions are recorded in [docs/DESIGN.md](docs/DESIGN.md) (in Chinese); a change that goes against one of them needs that discussion first.
- Issues and pull requests can be written in English or Chinese. Most design documents and code comments are in Chinese.

## Rules the code follows

- **Fail closed.** When something is unknown or broken, client traffic stops. No change may add a path where client traffic leaves outside the tunnel, also not for a moment during start-up, updates or errors. The two exceptions are described in the README section [Fail-closed by design](README.md#fail-closed-by-design).
- **No traces on the device.** privd and the other programs never log destinations, names that clients look up, subscription addresses, client addresses, keys, WiFi names or similar data. Principle 6 in DESIGN.md §1.1 lists what the logs must never contain.
- **Untrusted input goes through privparse.** Subscriptions, share links and other data from outside are fetched and parsed in the sandboxed privparse process, and privd checks the result again.
- **Simple for the user.** A new option needs a strong reason. The device should work with the defaults.
- **Interface text** follows the style rules in DESIGN.md (D80): short, plain sentences, no contractions and no exclamation marks in English. `web/src/lib/i18n.test.ts` and `privweb/tests/i18n_codes.rs` check them. New text needs both the English and the Chinese version.

## Tests

Run the tests that cover your change before you open a pull request. The commands are in the README section [Building and testing](README.md#building-and-testing). In short:

- web UI: `npm run check` and `npm test` in `web/`;
- Rust: `cargo test --workspace`;
- network behavior: the simulated network tests in `sim/tests` (Linux, root);
- firmware: the QEMU tests in `firmware/qemu/tests` (Linux, root).

A change to the firewall, routing, DNS or the tunnel configuration needs a test in the simulated network that shows no traffic leaves outside the tunnel.

## Sign your commits (DCO)

Contributions are accepted under the project's license, the GNU General Public License version 3 or any later version (see [LICENSE](LICENSE)). There is no contributor license agreement. Instead, each commit carries a `Signed-off-by` line, which certifies the [Developer Certificate of Origin 1.1](https://developercertificate.org/): that you wrote the change or have the right to submit it under this license.

```bash
git commit -s
```

Use a name that you are known by. A pseudonym that you use consistently is fine.

## Keep your address private

Commits are public and stay in the history. If you do not want your email address in them, use the private address that GitHub gives you (Settings → Emails → "Keep my email addresses private") as your commit address:

```bash
git config user.email "ID+USERNAME@users.noreply.github.com"
```

Also check that screenshots, logs and test data in your change contain no addresses, keys or names of your own devices and servers.
