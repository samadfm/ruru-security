# Ruru Vision

## The problem

Strong security today is split across many paid products: antivirus, EDR, XDR, MDR, ITDR, posture scoring, DLP, DSPM, email security and GenAI data controls. Each has its own agent, console and licence. Individuals and very small businesses cannot afford or manage that stack, so they rely on whatever is built into the operating system, usually left on default settings and never reviewed.

## The idea

Ruru combines those capabilities into 1 open source product that:

1. Uses the protection already built into the operating system (Microsoft Defender on Windows) as the scanning engine, and makes it fully configured, monitored and explained.
2. Adds its own telemetry, behaviour detection and response on top.
3. Adds data security: knowing where sensitive data lives on the device and stopping it from leaking, including into AI chat tools.
4. Gives a single security score that a non technical person understands.
5. Explains every alert in plain language using a local AI model.
6. Runs fully on the user's own device, with no account and no data sent anywhere by default.

## Principles

* **Private by default.** Nothing leaves the device unless the user turns it on.
* **Open by design.** Every rule, score and decision can be read and audited.
* **Original.** Built from our own design, not copied from any product (see `CLEAN_ROOM.md`).
* **Secure first.** Ruru itself must never become the weakest part of the machine.
* **Plain language.** Every screen and alert must make sense to a non technical user.
* **Light.** Target under 100 MB RAM and under 2 percent CPU at idle.

## Target customers (ADR-021)

Small and medium businesses, typically 5 to 500 devices, and the IT providers who look after them. They need the protection of an enterprise EDR, XDR and email security stack without enterprise cost or complexity, and they want to keep their data on their own server.

## Scope for version 1

In scope:

* Ruru Server, self hosted, with web console, policies, device registry, alerts, audit and roles
* Ruru Agent for Windows 10, 11 and Windows Server 2019 and later
* Antivirus management, posture score, EDR detection and response, USB control, web filtering, firewall rules, patch management for Windows and common apps
* Email security for Microsoft 365 and Google Workspace

Later:

* Linux agent, then macOS agent
* Multi tenant mode for IT providers
* AI assistant, data security, XDR correlation across email and network sources

## Sustainability model (to be confirmed by Sam)

* Core platform free and open source.
* Optional paid support, hosting and advanced features for businesses and IT providers.
* Donations through the Maizura Digital Empowerment Trust for community users.
