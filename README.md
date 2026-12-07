# ca-rehearsal

Read-only Microsoft Entra Conditional Access rehearsal: groups report-only would-block sign-ins by cause and fix, and maps policy coverage per account.

Status: early. The library skeleton and the CI gates are in place; the views are being built.

## What it will do

- **Rehearsal:** for a report-only policy, group the sign-ins it would block or challenge by cause, with a suggested fix and an outcome kind (intended, or fix first). The headline says whether the policy is ready to enforce, with three counts: days of data, unexplained groups and fix-first groups.
- **Coverage:** for every account, what the enabled policies require across device, platform, client and network cases. Accounts that meet nothing are listed first. Honoured exclusions are listed by object id. What the tool does not evaluate is printed in every report and is never counted as covered.

It signs in as you with read-only delegated permissions, writes a local report, and sends nothing anywhere else.

## Matcher

The matcher reads Graph `conditionalAccessPolicy` JSON and answers two questions:

- per policy, does it require MFA on every sign-in (`requires_mfa_on_every_sign_in`);
- per sign-in case, which policies apply and what they require together (`evaluate`): blocked, MFA
  and a device control, MFA only, a device control only, nothing, or not evaluated. Alongside the
  requirement, `can_be_met` says whether the case can meet it: yes, no (naming the policy, the
  control and why), or unknown (naming the case input that is missing).

`evaluate` takes an `EvaluateOptions`, which holds caller-supplied data such as application suite
membership. The library holds no suite contents. The case may carry the device's `joinType`, and the
account may carry its `homeTenantId`.

A condition it does not evaluate is reported by its member path and never counted as covered. The
evaluated members are listed in `data/evaluated_conditions.json`; test vectors are in `vectors/`.
Sources and decisions: [docs/p2-notes.md](docs/p2-notes.md).

## Neutral-name gate

CI refuses a fixed list of names in the tree, the commit messages and the pull request text (`ci/neutral_names.py`). The list is stored as SHA-256 hashes in `ci/denylist.sha256`. That keeps the names out of the plain text; it is not secret, because a short word is easy to recover from its hash.

## License

MIT. See [LICENSE](LICENSE).
