# first-boot provisioning for a clean VM

Prepares a fresh Ubuntu 22.04+ amd64 server for gipnoz. 

It does NOT configure gipnoz itself this is your manual steps over SSH afterwards.

## What it does

- upgrades all packages, installs curl/unzip/ufw/fail2ban/unattended-upgrades/neovim
- creates a sudo admin user with your SSH public key and passwordless sudo
- locks the root password, disables SSH for root completely
- hardens sshd
- UFW: deny incoming by default, allow 22/tcp, 80/tcp, 443/tcp, 443/udp
- fail2ban sshd jail
- unattended-upgrades for security updates
- Docker CE + compose plugin from the official Docker repo
- downloads the latest gipnoz server bundle (stable|alpha) and unpacks it to `/opt/gipnoz`

After the playbook finishes, the only way in is `ssh <admin_user>@<vm>` with your key.

## Run

```bash
ansible-playbook -i inventory.ini playbook.yml
```
