# Client User Guide

This guide is for people who use a computer managed by their company's Ruru Server. You do not sign in to the Ruru Console. This guide explains what you see on your device and what it means.

## What is Ruru

Ruru is security software your IT team runs on a server they control. A small **agent** runs on your computer in the background. It checks your security settings, runs scans, and reports status to your IT team. You cannot turn it off, change its settings, or uninstall it — only your IT team can do that.

## The menu bar / system tray icon

### Windows

A small owl icon appears in the system tray (bottom right, near the clock).

- **Green** — Everything is good. Security score is high, protection is on, last check in was recent.
- **Yellow** — Something needs attention. For example, a scan is overdue, or a setting was changed.
- **Red** — A threat was found, or protection is off.

Click the icon to see:
- **Security score** (out of 100)
- **Protection status** (Antivirus, Firewall, USB, Web, etc. — green check or red cross)
- **Last check in** (when the agent last talked to the server)
- **Run quick scan** button
- **Open Windows Security** button (opens Microsoft Defender)

### macOS

An owl icon appears in the menu bar (top right).

Click to see the same information as Windows.

### Linux

No persistent tray icon (most Linux desktops don't use one). Status is available via the command line:

```bash
ruru-agent status
```

## Security score

Your computer gets a **security score out of 100**. It is based on posture checks like:

- Is real time antivirus on?
- Is the firewall on?
- Is the OS up to date?
- Is disk encryption on (BitLocker / FileVault)?
- Are automatic updates enabled?
- Is screen lock set?
- ...and more

**Your IT team sets the target score.** If your score drops below the target, you may see a notification.

## Notifications you might see

| Notification | What it means | What to do |
|--------------|---------------|------------|
| "Security score dropped" | A posture check failed | Click to see which check failed. Often fixed by turning on a Windows/macOS setting. |
| "Threat found and moved to safety" | Antivirus caught something | No action needed. Your IT team was alerted. |
| "USB device blocked" | You plugged in a storage device that policy blocks | Contact IT if you need an exception. |
| "Scan overdue" | A scheduled scan hasn't run | Click **Run quick scan** in the tray menu. |
| "Restart needed for updates" | Windows/macOS updates installed | Restart when convenient. |

## Running a scan

You can run a scan anytime:

1. Click the tray icon.
2. Click **Run quick scan**.
3. The scan runs in the background. You'll see a notification when it finishes.

**Quick scan** checks common locations (takes a minute or two). **Full scan** checks the whole disk (takes longer, usually scheduled by IT).

## What your IT team can see

Your IT team sees:
- Device name, OS, hardware
- Security score and which checks pass/fail
- Installed software (for patch management)
- Whether antivirus, firewall, encryption are on
- Alerts (threats found, settings changed, overdue scans)
- Last check in time

Your IT team **cannot see**:
- Your files, documents, or browser history
- Keystrokes or screen content
- Passwords or personal data
- Which websites you visit (unless Web protection is on and blocks a site)

## What you cannot do

By design, you cannot:
- Turn off the agent or any protection module
- Change security settings (firewall, antivirus, USB, web filtering)
- Uninstall the agent
- Stop scans or updates

If something is blocking your work (for example a website you need for your job), **contact your IT team**. They can create an exception in the policy.

## Common questions

### Why is my computer slower?

The agent uses very little resources (under 60 MB RAM, under 1% CPU at idle). If you notice slowness, it's likely a scan running. Scans are scheduled by IT — usually daily quick, weekly full.

### Can I use my own antivirus?

No. Ruru uses Microsoft Defender as its antivirus engine on Windows. We say this plainly and never claim our own detection engine. Running two antivirus products causes conflicts and reduces protection.

### A website is blocked that I need for work

Contact your IT team. They can add it to the allow list in the Web protection policy.

### A USB drive was blocked

Your company policy blocks unknown USB storage devices. Contact IT to add the device to the approved list.

### I got a "Restart needed" notification

Updates were installed. Restart when you can. Your IT team may have set a deadline.

### Can I see the Ruru Console?

No. The console is for IT admins only. You see only the tray icon and notifications.

## Getting help

If something isn't working:
1. Check the tray icon — is it green, yellow, or red?
2. Try **Run quick scan**.
3. Restart your computer.
4. Contact your IT team with:
   - Your device name (shown in the tray menu)
   - What you were doing when the issue happened
   - Any notification text you saw

## Privacy

Ruru is self hosted by your company. No data leaves your company's network unless your IT team configures an integration (for example, email security with Microsoft 365). The agent does not phone home to any external server.