# Tests before a stable release

Build checks:

```text
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --release --locked
```

The [physical evidence](VALIDATION.md) covers initial scrolling and Bluetooth
reconnect on one Windows 11 machine. Still check:

- Horizontal scrolling in ordinary content, speed and direction.
- 30+ minutes idle, sleep/wake and cold reboot.
- Rollback and restoration of native movement/clicks.
- Remove all while the driver is already stopping. Check that setup waits
  without sending a second stop and removes owned files only after a confirmed
  stop. If Windows refuses to unload it (1052), keep the journal and check that
  the driver and service remain. Restart Windows and retry Remove all from the
  same folder, even if the recorded mice are no longer listed.
- After Remove all succeeds, check that the completed journal is saved as
  `removed-1-magic-scroll.state.json`. Reinstall and remove again in the same
  folder. The next record must leave the first intact. An incomplete rollback
  or a failed attempt to add a mouse must keep the active journal.
- With a pending journal already present, Remove all must stop before changing
  any attachments, files or services. Both journal files must stay intact.
- Multiple paired mice: select one and add another later; install all; reconnect
  a disconnected selected mouse; remove one and verify the other still scrolls;
  remove all and verify both still move and click. Remove the last recorded mouse
  individually, then use Remove all to clean up owned shared components.
- Upgrade a previous single-mouse journal, and exercise failures and rollback
  while adding a mouse without disturbing existing attachments.
- Reuse a verified pre-existing driver without its journal, including with no
  local download; remove the new attachment and confirm the original service,
  driver, and pre-existing mouse attachments remain intact. Reject mismatched
  or incomplete services and driver files.

Use disposable test machines for installer failures: missing administrator access,
existing files/services/filters, wrong hashes or signatures, driver-load refusal,
disk/write failures, device disappearance and restart/unload failures. Confirm
that only this installation is undone and unrelated filter entries are preserved.

Interrupt installation after each step to test recovery. The journal is not yet
fully crash-consistent. Windows refusal must stop installation; security settings
must remain unchanged. A running service alone does not prove scrolling works.
