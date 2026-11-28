# Publish a SAW beta

Set the release version in `ui/src-tauri/tauri.conf.json`. The application,
supervisor, `session_info`, and MCPB manifests read that version. After the
change is reviewed and merged, tag the commit `vX.Y.Z` and push the tag.
The release workflow verifies that the tag matches the app version and is
reachable from `main`.

The workflow publishes `ubuntu-python`, `node`, `build-tools`, and
`sa-egress` under `ghcr.io/<owner>/<repo>/`. On the first release, GitHub
creates new packages as private. Change the visibility of those four packages
to **Public** in their package settings and rerun the workflow. Installer
publication waits for anonymous access to every digest. Only make these four
reviewed images public.
[GitHub package visibility](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility)

The Ubuntu build uses 22.04 to support that glibc baseline. Its smoke test
installs the Debian package in a clean Ubuntu 22.04 container, runs
`sa-supervisor --version` and `sa-supervisor mcp --selftest`, checks for a
visible window under Xvfb, and uninstalls. It also opens the AppImage without
FUSE. The Windows job checks the NSIS installer in a temporary location,
exercises the installed supervisor and desktop launch, and runs the
uninstaller.

Both builds must pass before the workflow creates an unsigned pre-release
with the installers, standalone MCPBs, `SHA256SUMS`, and
[installation notes](beta-install.md). Check the asset list and download the
checksums from the release page before sharing it.
