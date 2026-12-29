# Ruru User Experience Rules

Owner: Claude. Goal from Sam: friendly for normal users and for admins, with simple words.

## 1. Two modes

| Mode | For | Shows |
|---|---|---|
| Simple (default) | Home users | Security score, a few large status cards, plain alerts with 1 recommended button |
| Expert | Admins and IT people | Everything in Simple, plus event search, rule details, MITRE ATT&CK IDs, raw RES JSON, audit log, policy editor |

Switching modes never changes protection. It only changes what is shown.

## 2. Words we use

| Never show in Simple mode | Show instead |
|---|---|
| EDR, XDR, telemetry | Threat watch |
| Posture, hardening | Security score |
| Quarantine | Moved to a safe place |
| Remediation | Fix |
| IOC, indicator | Warning sign |
| False positive | This was safe |
| Persistence | Starts automatically |
| Exfiltration, DLP | Data leaving your PC |
| Tenant | Family account or Business account |
| Policy | Rules |
| Severity critical, high, medium, low | Act now, Important, Worth a look, For your information |

## 3. Every alert answers 4 questions

1. What happened? (1 sentence)
2. Is it dangerous? (Act now, Important, Worth a look, For your information)
3. What did Ruru already do?
4. What should I do? (1 recommended button, other options under More)

## 4. Design rules

* Plain English first. Te reo Māori, Hindi and other languages through translation files later.
* No dark patterns, no scare tactics, no upsell inside alerts.
* Every screen works with keyboard only and with Windows screen readers.
* Every action that changes protection says exactly what will change before it happens.
* Colours always come with a word or icon, never colour alone.
