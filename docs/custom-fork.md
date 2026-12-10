# Custom fork

`BierDav/netbird` is NetBird with patches for the owner's fleet: the macOS
client (daemon and UI) and the NixOS client in `david-cluster-1/fleet`. The
`patched` branch is the default branch. It started at upstream `v0.85.0` and
follows upstream's latest release. Its patches are listed in `.fork-kit.toml`.

Planned first patch: Norton VPN countries as exit nodes in the client. The
client reads Norton's country list itself and opens the IKEv2 tunnel to a
country only while it is selected, with no NetBird peer or route per country.

## Keeping up with upstream

[fork-kit](https://github.com/BierDav/fork-kit)'s central `sync-forks.yml`
merges upstream's latest release into `fork-kit/sync` every two hours and
keeps one pull request into `patched` open for it.

- **Clean merge, required checks green:** the PR merges itself.
- **Conflicts:** the PR is labelled `fork-kit:conflict` and names the patches
  involved. Resolve them on `fork-kit/sync`, then merge the PR.
- **Holding a PR:** add the label `fork-kit:hold` to any PR into `patched`.
  The required check `fork-kit/hold` then fails and auto-merge goes off.

Upstream's own workflow changes are pushed without review
(`workflow_changes = "push"`): the repository has no secrets and a read-only
`GITHUB_TOKEN`.
