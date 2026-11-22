# Lab Journal

## 2026-11-20: Phase 0
- What I did: created git repo/ gave authorize to git via terminal/ added few folders, files/ created venv for this project
- What broke: gh auth login/ connecting to github
- How I fixed it: help from claude/ steps to fix it like https, web browser and authorize
- What I learned: creating perfect repo with all requirements/ connecting git and github in mac/ use of gitignore to keep private data safe

## 2026-11-22: Phase 1 (Wazuh server)

**What I did**
- Built an Ubuntu Server 24.04 ARM64 VM in UTM (4 cores, 8 GB RAM, 60 GB disk, bridged network)
- Installed Wazuh with the installation assistant
- Logged in to the dashboard from my Mac
- Reserved the VM's IP address in my TP-Link router

**What broke**
- Installer kept restarting after install
- Dashboard showed "Something went wrong" (timeout error)
- wazuh-indexer service would not start
- VM's IP address changed after a restart, so SSH failed

**Why**
- The ISO was still attached, so the VM booted the installer again
- Root volume was only 28 GB and 100% full ("No space left on device")
- The router gave the VM a new IP (DHCP)

**How I fixed it**
- Deleted the USB/ISO drive in UTM (kept the VirtIO disk)
- Ran `lvextend -l +100%FREE -r` to use the full disk, then restarted indexer, manager and dashboard in order
- Checked the new IP with `ip -4 a`, then added a DHCP reservation in the router

**What I learned**
- Check `df -h` early when a service won't start
- A dashboard error can mean the database behind it is down
- A VM must be running before SSH works
- A fixed IP stops agents from losing the server