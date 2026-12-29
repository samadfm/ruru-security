// SPDX-License-Identifier: AGPL-3.0-only
export const helpText = `
## Script library

The Script library lets you save PowerShell and shell scripts, run them on managed devices with passkey approval, and review the output.

### How it works

1. **Create a script.** Choose a Client, give the script a name and description, pick PowerShell or Shell, and enter the script body.
2. **Save versions.** Each body you save becomes a new version. Older versions stay available so you can run the version the team reviewed.
3. **Run a script.** Pick a Client, then 1 device or all devices at a site, choose the script and version, and approve with your passkey.
4. **Review results.** The Executions tab shows the status, exit code and output for recent runs. Long output is shortened until you choose Show more.

### Security

- Scripts belong to the Client that owns them.
- Running a script waits for passkey approval and sends a signed command to the agent.
- The agent checks the signature before it runs any script.
- Every run is written to the audit log with the actor, target devices, script, version and result.

### Permissions

- **Owner and MSP Admin:** create, edit and delete custom scripts, and run them on any accessible Client.
- **Client Admin:** manage scripts for the Clients they can write to and run them.
- **Read only roles:** view the library and results.
`.trim();
