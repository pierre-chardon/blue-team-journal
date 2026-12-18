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

---

## HTTP – IP Restriction Bypass

- **Date:** December 18, 2026
- **Points:** 10
- **Type:** HTTP header manipulation
- **Tools:** curl (Kali Linux)

### Context

An intranet skips authentication for visitors coming from private IP addresses (RFC 1918). The goal is to get in from the Internet.

### What I learned

- **Behind a reverse proxy, the application never sees the client's real IP**, only the proxy's. The original address is passed along in an HTTP header, usually `X-Forwarded-For`.
- **Any client can write that header itself.** If the application trusts it blindly, claiming a private address (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) is enough to be treated as an internal user.
- `curl -H` is the quickest way to send a request with a custom header.
- I had defended against this very attack in my final project: the NginxLB reverse proxy of La Carte Mère overwrote `X-Forwarded-For` with the real connection address (`$remote_addr`), precisely so that a client could not inject a fake value. This challenge showed what happens without that line.

### SOC perspective

- **Prevention:** the edge proxy must overwrite (not append to) `X-Forwarded-For`, and the application must only trust it when the request comes from a known proxy. Network location should never replace authentication: this is the zero trust principle.
- **Detection:** requests arriving from the Internet with a private address in `X-Forwarded-For`, or with several conflicting forwarding headers (`X-Forwarded-For`, `X-Real-IP`, `Client-IP`), are a classic spoofing signal for a WAF or SIEM rule.
