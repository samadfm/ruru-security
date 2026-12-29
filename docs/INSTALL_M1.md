# Ruru M1 home test install (Windows 11)

## A. Server PC (also gets its own agent)
1. Open PowerShell as Administrator.
2. winget install PostgreSQL.PostgreSQL.16  (remember the postgres password you set)
3. Close and reopen Administrator PowerShell. Check: psql --version
   If not found: $env:Path += ';C:\Program Files\PostgreSQL\16\bin'
4. $env:PGPASSWORD = 'your postgres password'
5. cd C:\RURU
6. powershell -ExecutionPolicy Bypass -File .\packaging\windows\install-all-local.ps1 -SkipBuild -TrustLocalCA
7. Remove-Item Env:PGPASSWORD
8. Copy the yellow bootstrap code. Open https://127.0.0.1:9443
9. Setup wizard: bootstrap code, admin account, passkey (Windows Hello), save recovery codes offline.
10. Clients, Add Client, tick This is my own company.
11. Add devices, generate installer, copy the install-agent command, run it in Administrator PowerShell.
12. Device appears Pending, Approve it. Within about 1 minute: OS, disks, software, score.

## B. Laptops (same LAN)
1. Server PC: New-NetFirewallRule -DisplayName 'Ruru Agent 8443' -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow -Profile Private
2. Server PC: ipconfig, note IPv4 (example 192.168.1.50).
3. Console, Add devices, server address https://192.168.1.50:8443, generate installer.
4. Copy C:\RURU\packaging\windows\install-agent.ps1 and ruru-agent.exe to the laptop, run the command as Administrator.
5. Approve in console.

## Known M1 gaps
- Module policy travels over mTLS from the database but is not yet signed (post M1).
- Unsigned dev binaries: SmartScreen or Defender may warn.
- Console only on 127.0.0.1 of the server PC.
