# Ruru UX standard (applies to every screen, console and tray)

Owner rule (Sam 2026-12-07): the owner must never have to ask for these. Every coder follows this list on every page; Claude rejects any screen that misses one.

## Every page
1. A one line description under the page title saying what the page is for.
2. A Help button (top right) that opens a Help drawer: what this page does, how it works, common tasks step by step, and a link to the full guide in docs. Text lives in console/src/lib/help/<page>.ts so it can be edited without touching layout.
3. Loading uses skeletons, empty states explain the next step with one button, errors say what happened and what to do, never a raw error code alone.
4. Light and dark, readable at 1366x768, keyboard usable, AA contrast, icons from one inline SVG set.

## Every setting and field
1. A label, a short help line under it, and an info icon (i) with a tooltip that explains what it does, a safe default, and when to change it. Tooltips open on hover and keyboard focus and are read by screen readers.
2. Sensible defaults filled in. Advanced options folded under Advanced.
3. Validation inline as the user types, in plain words.
4. A Test button wherever something can fail outside Ruru (SMTP, SSO, server addresses, webhooks).

## Accounts
1. First run: a setup wizard creates the owner account (this is the sign up for a new installation; a self hosted security console never has open public sign up, because anyone on the network could create an admin).
2. New users join by invite link from Team (email sent when SMTP works, otherwise a copy link button). The sign in page shows Have an invite link.
3. Forgot password on the sign in page: when SMTP is configured, sends a single use reset link (15 minutes, rate limited, the same answer whether the email exists or not, passkey or second factor still required after reset). When SMTP is not configured, the page says Ask your Ruru owner to reset your password, and the owner can reset it from Team. Owner lockout recovery: recovery codes, and a documented command on the server PC.
4. Two step sign in, passkey first.

## Email (SMTP)
1. Presets: Microsoft 365, Google Workspace, Gmail with an app password, Other. The preset fills host, port and security; the user types only the sending address and password or app password.
2. Each field has the info tooltip; a Send test email button with a plain result (sent, wrong password, blocked port, needs app password).
3. A banner on Team and Alerts when SMTP is not set up, with a link to set it up.

## Words
Plain English for a small business owner, sentence case, no jargon without a tooltip, no dashes, no exclamation marks, numbers as digits.
