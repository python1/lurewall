# Changelog

## 0.5.0

- Every new firewall restriction, retry and restore is preceded by a durable, signed `block_intent` event naming the address and expiry. If the signed log cannot be written (for example below the free-disk floor), no new restriction is applied and an alert is raised. Expiry, manual unblock and cleanup still work.
- **Restart behavior change:** if the signed log cannot be written at startup, existing restrictions are not re-applied. An entry still in the kernel stays until its original expiry; one lost in a reboot stays absent until the log is writable again, when reconciliation records a fresh intent and restores it.
- Lurewall attaches its drop rules only during a signed reconciliation that also removes unknown entries in the same nftables transaction. A block is applied only when the filter is attached.
- Firewall outcomes record the live state read back from nftables: `present` only when the set entry exists and the table, input hook and both drop rules are in place; otherwise `detached`, `absent` or `different_expiry`.
- The lab scorer credits enforcement only with signed request receipts, exclusive attribution between overlapping runs, a successful apply and an observed `present` entry, plus an observed removal where a case requires expiry.
- A manual unblock saves the release before removing the firewall entry, so a restart cannot bring a released block back.
- The reader advances its cursor only after engine state and issuance receipts are saved, so a crash cannot lose an issuance receipt.

## 0.4.1

- Agent identity checks ignore crawler names introduced by the word `like` in a User-Agent. A separate claim in the same header is still checked.
- `lurewall doctor` explains when the service account lacks permission to inspect nftables. A successful query identifies whether the managed table exists, and probe faults retain their diagnostic details.

Created by Paul Charydczak
