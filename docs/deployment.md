# Deployment on Ubuntu

1. **Provision** a disposable Ubuntu 22.04/24.04 VM first. Create DNS A/AAAA records and open ports 80/443.
2. **Install**: `sudo scripts/install_ubuntu.sh` (Python 3.12 required).
3. **Configure**: `sudo nexbackend init -c /etc/nexbackend/config.yml`; set real domains, email, `agree_tos`, backends; use `/var/lib/nexbackend` and `/var/log/nexbackend` for state and logs. Put secrets in `/etc/nexbackend/nexbackend.env` (`chmod 600`).
4. **Check**: `nexbackend check -c /etc/nexbackend/config.yml`.
5. **Rehearse**: `sudo nexbackend setup --dry-run -c ...` and `--show-config`.
6. **Test certificates** with `ssl.staging: true`, then switch it off and run `setup` again.
7. **Setup**: `sudo nexbackend setup -c ...` (answers the domain-authorization and package prompts, or use `--yes`).
8. **Operate**: `nexbackend status`, `nexbackend logs -f`, `sudo nexbackend restart` after gateway config changes, `sudo nexbackend reload` after Nginx-related changes, `nexbackend backup` before manual edits.

Roll back with `sudo nexbackend restore --list` and `sudo nexbackend restore <ID>`.
