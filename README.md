මෙන්න VPS එකේ FluxDNS ස්ථාපනය කිරීමේ සිට `systemd` 24/7 ක්‍රියාත්මක කිරීම සහ `Dynu.com` (`dns_dynu`) හරහා Root + Wildcard TLS certificates සමඟ per-device Private DNS (DoT) ක්‍රියාත්මක කරන තෙක් සම්පූර්ණ `README.md` එක:

```markdown
# FluxDNS — 24/7 VPS Deployment & Per-Device DoT (Dynu Wildcard TLS) Guide

A complete guide to deploying **FluxDNS** on an Ubuntu VPS as a 24/7 `systemd` service with **DNS-over-TLS (DoT)** support for both the root domain (`<subdomain>.mywire.org`) and wildcard subdomains (`<device>.<subdomain>.mywire.org`) using **Dynu.com** and **`acme.sh`**.

---

## Architecture Overview

* **DNS & DoT Resolver:** FluxDNS running on Linux (`systemd`) with low memory footprint (~6 MB RAM) and per-device hostname identification via TLS SNI.
* **Domain & DNS Provider:** **Dynu.com** free DDNS domain (`*.mywire.org`) supporting multiple TXT records and HTTP/OAuth2 API automation (`dns_dynu`).
* **TLS Certificate Automation:** `acme.sh` with Let's Encrypt issuing a single SAN certificate covering both `<subdomain>.mywire.org` and `*.<subdomain>.mywire.org`, with automatic renewal and `systemd` reload hooks.

---

## Prerequisites

* An Ubuntu VPS with a public IPv4 address (example used: `129.150.38.160`) and SSH access.
* Firewall / Security List rules allowing inbound TCP/UDP ports `53` (DNS) and TCP port `853` (DoT), plus dashboard access port (e.g., `8080` or via reverse proxy/SSH tunnel).
* A free account on **[Dynu.com](https://www.dynu.com/)**.

---

## Step 1: Prepare the VPS & Install FluxDNS

SSH into your VPS and create the FluxDNS directory structure:

```bash
mkdir -p /home/ubuntu/fluxdns/data/certs
cd /home/ubuntu/fluxdns

```

Place your `fluxdns` binary (and any required config/assets) in `/home/ubuntu/fluxdns`, ensure it is executable, and grant permission to bind privileged ports (`53`, `853`) without running as root:

```bash
chmod +x /home/ubuntu/fluxdns/fluxdns
sudo setcap 'cap_net_bind_service=+ep' /home/ubuntu/fluxdns/fluxdns

```

---

## Step 2: Configure FluxDNS as a 24/7 `systemd` Service

Create the `systemd` service file so FluxDNS starts automatically on boot and restarts if it exits:

```bash
sudo tee /etc/systemd/system/fluxdns.service > /dev/null <<'EOF'
[Unit]
Description=FluxDNS Filtering & DoT Resolver
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=ubuntu
WorkingDirectory=/home/ubuntu/fluxdns
Environment=GOMEMLIMIT=256MiB
ExecStart=/home/ubuntu/fluxdns/fluxdns
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

```

Reload `systemd`, enable the service, and start FluxDNS:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now fluxdns
sudo systemctl status fluxdns --no-pager

```

---

## Step 3: Set Up Domain & API Credentials on Dynu.com

1. Log in to **[Dynu.com](https://www.dynu.com/)** and go to **DDNS Services** -> **Add**.
2. Create a free hostname (e.g., `shadow-drk.mywire.org`):
* Set **IPv4 Address** to your VPS public IP (e.g., `129.150.38.160`).
* Enable **Wildcard Alias** so `*.shadow-drk.mywire.org` resolves to the same IP.
* Save the DDNS entry.


3. Go to Dynu **API Credentials** and generate/copy:
* **Client ID** (`Dynu_ClientId`)
* **Secret** (`Dynu_Secret`)



> **Security Note:** Never share or commit your `Dynu_Secret` in screenshots or repositories. If exposed, rotate it in the Dynu dashboard and update `~/.acme.sh/<domain>_ecc/<domain>.conf`.

---

## Step 4: Install `acme.sh` and Issue Root + Wildcard Certificate

Install `acme.sh` on the VPS if not already installed:

```bash
curl [https://get.acme.sh](https://get.acme.sh) | sh -s email=your-email@example.com
source ~/.bashrc

```

Issue a single Let's Encrypt certificate covering **both** the root domain and wildcard subdomains using `dns_dynu`:

```bash
export Dynu_ClientId="<YOUR_DYNU_CLIENT_ID>"
export Dynu_Secret="<YOUR_DYNU_SECRET>"

~/.acme.sh/acme.sh --issue --server letsencrypt --dns dns_dynu \
  -d "shadow-drk.mywire.org" \
  -d "*.shadow-drk.mywire.org" \
  --dnssleep 30

```

Wait for the output to show **`Cert success`**. Because Dynu supports multiple TXT records and API automation, both the root and wildcard challenges verify cleanly.

---

## Step 5: Install Certificate Files & Configure Auto-Reload

Install the issued certificate and private key into `/home/ubuntu/fluxdns/data/certs/` and configure `--reloadcmd` so `acme.sh` automatically restarts FluxDNS after renewals:

```bash
~/.acme.sh/acme.sh --install-cert -d "shadow-drk.mywire.org" --ecc \
  --key-file /home/ubuntu/fluxdns/data/certs/privkey.pem \
  --fullchain-file /home/ubuntu/fluxdns/data/certs/fullchain.pem \
  --reloadcmd "sudo systemctl restart fluxdns"

```

Verify the certificate files exist:

```bash
ls -la /home/ubuntu/fluxdns/data/certs/

```

---

## Step 6: Enable TLS `files` Mode in FluxDNS

1. Open the FluxDNS web dashboard (`http://<YOUR_VPS_IP>:8080`) and go to the **Setup** tab.
2. Under **Android Private DNS (DoT / TLS)**, configure:
* **TLS Mode:** `Certificate Files (Certbot / acme.sh)`
* **Private DNS Hostname:** `shadow-drk.mywire.org`
* **Cert File:** `/home/ubuntu/fluxdns/data/certs/fullchain.pem`
* **Key File:** `/home/ubuntu/fluxdns/data/certs/privkey.pem`


3. Click **Save TLS Settings** and restart FluxDNS:

```bash
sudo systemctl restart fluxdns

```

---

## Step 7: Connect Devices & Verify Per-Device Analytics

On Android (**Settings -> Network & internet -> Private DNS -> Private DNS provider hostname**), enter any of the following:

* **Root domain:** `shadow-drk.mywire.org`
* **Per-device hostname:** `phone.shadow-drk.mywire.org`, `laptop.shadow-drk.mywire.org`, `tab.shadow-drk.mywire.org`

Open apps or browse websites, then check the FluxDNS **Analytics** and **Logs** tabs:

* Device names (such as `phone`) appear in the device filter dropdown.
* Queries, block rates, and resolved domains are tracked live.

---

## Troubleshooting

* **Why not DuckDNS alone for Root + Wildcard together?** DuckDNS only maintains a single TXT record at a time, causing concurrent root and wildcard ACME TXT challenges to overwrite each other.
* **Why not ClouDNS Free API?** ClouDNS restricts HTTP API access to paid plans, whereas Dynu provides free API access compatible with `dns_dynu`.
* **Check service logs:**
```bash
sudo journalctl -u fluxdns -n 50 --no-pager

```



```

```
