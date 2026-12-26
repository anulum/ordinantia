<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — repository foundation
-->

# Security Policy

Report suspected security vulnerabilities privately to `protoscience@anulum.li`.
Do not file public issues for vulnerabilities awaiting a fix.
See `SECURITY-INSIGHTS.yml` for structured security metadata.

## Signed commits

Every commit since 13 December 2026 is signed, and `.github/allowed_signers`
lists the key. To verify the history of a clone, run:

```sh
git -c gpg.ssh.allowedSignersFile=.github/allowed_signers log --show-signature
```

After each push to `main`, a hosted job checks the whole signed history against
the list that was on `main` before the push. A push therefore cannot admit its
own key. The job reports after the push and does not prevent it.
