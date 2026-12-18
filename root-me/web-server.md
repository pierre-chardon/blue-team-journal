# Root-Me – Web Server

Offensive web challenges, worked with a purple team mindset: for each attack, how it works and how a SOC would spot or prevent it. Solutions, flags and passwords are not published, in line with Root-Me's rules.

---

## HTML – Source Code

- **Date:** December 18, 2026
- **Points:** 5
- **Type:** client-side reconnaissance
- **Tools:** web browser (view source)

### Context

A login page asks for a password. The hint: don't look too far.

### What I learned

- **Everything sent to the browser is public.** HTML, comments, JavaScript and hidden fields can be read by anyone with "View source" (`Ctrl+U`) or the developer tools. A secret left there is not protected, only hidden from casual eyes.
- Reading the source is the first reconnaissance step on any web target: comments, old endpoints, API keys and framework versions often leak there.

### SOC perspective

- This is a development hygiene issue more than an attack: there is nothing malicious to detect in the logs, since the attacker only loads the page like any visitor.
- Prevention: never keep credentials or validation logic on the client side, strip comments from production builds, and run secret scanning in the CI pipeline before deployment.
