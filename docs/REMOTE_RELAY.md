# Self-Hosted Remote Desktop Relay (RustDesk OSS)

Ruru Remote desktop v0 uses your own self-hosted RustDesk OSS servers (`hbbs` for ID/rendezvous and `hbbr` for relay). Ruru never routes remote desktop traffic through third-party public relays.

## 1. Firewall ports

Open these ports on the server running `hbbs` and `hbbr`:

| Port | Protocol | Service |
|---|---|---|
| `21115` | TCP | `hbbs` NAT type test |
| `21116` | TCP and UDP | `hbbs` ID registration, heartbeat, and hole punching |
| `21117` | TCP | `hbbr` encrypted relay traffic |

## 2. Install on Windows (as Windows services)

1. Download the official RustDesk Server OSS Windows zip (`hbbs.exe` and `hbbr.exe`) from the RustDesk Server releases page and extract to `C:\ProgramData\Ruru\RustDeskServer\`.
2. Start `hbbs.exe` once in `C:\ProgramData\Ruru\RustDeskServer\` so it generates `id_ed25519` (private key, keep strictly private) and `id_ed25519.pub` (public key).
3. Register both binaries as Windows services using NSSM or `sc.exe`:
   - Service `RustDeskHBBS`: `C:\ProgramData\Ruru\RustDeskServer\hbbs.exe -k _` (the `-k _` flag refuses any client that does not present the pinned public key).
   - Service `RustDeskHBBR`: `C:\ProgramData\Ruru\RustDeskServer\hbbr.exe -k _`
4. Restrict NTFS permissions on `C:\ProgramData\Ruru\RustDeskServer\id_ed25519` so only `SYSTEM` and `Administrators` can read it.

## 3. Install on Linux (systemd)

1. Place `hbbs` and `hbbr` in `/usr/local/bin/` and create `/var/lib/rustdesk-server` owned by a dedicated `rustdesk` system user (`0700`).
2. Create `/etc/systemd/system/rustdesk-hbbs.service`:
   ```ini
   [Unit]
   Description=RustDesk ID and Rendezvous Server (hbbs)
   After=network-online.target

   [Service]
   User=rustdesk
   WorkingDirectory=/var/lib/rustdesk-server
   ExecStart=/usr/local/bin/hbbs -k _
   Restart=always

   [Install]
   WantedBy=multi-user.target
   ```
3. Create `/etc/systemd/system/rustdesk-hbbr.service` with `ExecStart=/usr/local/bin/hbbr -k _` and the same `User` and `WorkingDirectory`.
4. Enable and start both services:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now rustdesk-hbbs rustdesk-hbbr
   ```

## 4. Find the relay public key

Read the single base64 line inside `id_ed25519.pub`:
- Windows: `C:\ProgramData\Ruru\RustDeskServer\id_ed25519.pub`
- Linux: `/var/lib/rustdesk-server/id_ed25519.pub`

Never copy or share `id_ed25519` (the private key).

## 5. Configure in Ruru

1. Open the Client in the Ruru Console.
2. Go to **Settings -> Remote desktop relay** (Owner or MSP admin only).
3. Enter your relay hostname (for example `relay.example.co.nz` or `relay.example.co.nz:21116`) and paste the contents of `id_ed25519.pub`.
4. Click **Save relay settings** and approve with your passkey.
5. Ensure **Settings -> Features -> Remote desktop** is switched **On** for the Client.

Agents receive the relay host and pinned public key inside their signed policy over mTLS, write `RustDesk2.toml` with `approve-mode = 'both'`, and display their Remote ID and 10-minute rotating one-time password strictly in the local Ruru tray.
