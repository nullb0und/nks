# Install the SAW beta

Download the x86-64 installer and `SHA256SUMS` from the same release.
The beta builds are unsigned.

- **Windows 11**. Install Docker Desktop and enable **Use the WSL 2 based
  engine** under **Settings → General**. Use Linux containers and start
  Docker Desktop before opening SAW. Compare the installer hash from
  `Get-FileHash .\saw-*-windows-x86_64-setup.exe -Algorithm SHA256` with
  `SHA256SUMS`. If the verified unsigned installer shows SmartScreen, select
  **More info** and **Run anyway** where your Windows policy permits it.
  [Docker Desktop WSL 2 setup](https://docs.docker.com/desktop/features/wsl/)
- **Ubuntu 22.04 or newer**. Install and start Docker Engine 28 or newer.
  Make sure `docker info` works as your regular user. Verify the downloaded
  package with `sha256sum --ignore-missing --check SHA256SUMS`. Install the
  Debian package with `sudo apt install ./saw-*-linux-x86_64.deb`, or run the
  AppImage after making it executable with `chmod +x saw-*-linux-x86_64.AppImage`.
  If FUSE is unavailable, run the AppImage with `--appimage-extract-and-run`.
  [Docker Engine installation](https://docs.docker.com/engine/install/ubuntu/)

Open **Sandboxed Agent Workbench**. If startup reports a Docker problem,
follow the steps in the notice and select **Retry startup**. The first session
pulls its selected sandbox image and the egress image from public GHCR using
digests. Later sessions reuse the images already on the machine.

On **Home**, select **Open Claude setup**. Both platform extensions are
included in the installers and available on the release page. The wizard opens
the file for your platform. On AppImage, SAW keeps a local copy of its Claude
bridge so the extension can find it between launches.

Use **Installed apps** on Windows to uninstall SAW. On Ubuntu, use
`sudo apt remove sandboxed-agent-workbench` for the Debian package or delete
the AppImage. Uninstalling keeps session data and Docker images. Remove the
Claude extension in Claude Desktop or use **Disconnect** if you used the config
fallback.
