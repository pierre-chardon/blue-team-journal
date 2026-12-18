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

---

## HTTP – Open Redirect

- **Date:** December 18, 2026
- **Points:** 10
- **Type:** parameter tampering
- **Tools:** browser (view source), `md5sum`, curl (Kali Linux)

### Context

A page offers redirect buttons to a few social networks. The goal is to redirect to any other domain.

### What I learned

- **Open redirect:** a page that forwards visitors to the address given in a parameter. Without strict checks, an attacker can build a link that starts with a trusted domain and lands on a phishing site.
- **Spot the integrity parameter.** Each link carried the destination plus a second 32-character hex value. Its length suggested MD5; hashing the visible URL with `echo -n ... | md5sum` reproduced it exactly, which proved the hypothesis before using it.
- **An unkeyed hash is not a protection.** Anyone can compute the MD5 of any URL. A real integrity check needs a secret key (an HMAC) or, better, an allowlist of destinations.
- Two pitfalls on the way: the destination and the hash must cover exactly the same string (`google.com` is not `https://google.com`), and URLs containing `&` must be quoted in the shell, otherwise everything after it is cut off and run in the background.

### SOC perspective

- Open redirects are a favourite in phishing: the link shown in an email points to a legitimate domain, so users and some filters trust it.
- Prevention: redirect only to an allowlist of destinations (or to relative paths), or sign the parameter with an HMAC using a server-side secret; show an interstitial page when leaving the site.
- Detection: redirect parameters (`url=`, `next=`, `redirect=`, `return=`) pointing to external domains, especially in links reported from phishing emails.

---

## HTTP – User-Agent

- **Date:** December 18, 2026
- **Points:** 10
- **Type:** HTTP header manipulation
- **Tools:** curl (Kali Linux)

### Context

A page only lets in a specific "browser", identified by its User-Agent.

### What I learned

- **HTTP headers vs HTML:** HTML is the page content; HTTP headers are the metadata around each request and response (`Host`, `Cookie`, `User-Agent`, `X-Forwarded-For`...).
- **The User-Agent is declared by the client.** Browsers send something like `Mozilla/5.0 ...`, curl sends `curl/8.x`, tools such as gobuster send their own name. `curl -A <value>` replaces it with anything; `-v` shows the headers actually sent (lines starting with `>`).
- **Shell quotes are not part of the value:** `-A 'value'` and `-A value` send the same header; the quotes only protect special characters from the shell.
- Same mistake as the IP restriction bypass: the server trusted information the client controls.

### SOC perspective

- A User-Agent is a hint, never an access control or a proof of identity.
- Still useful for detection: default tool User-Agents (gobuster, sqlmap, curl, python-requests) on a public site are cheap, high-signal alerts, as in the CyberDefenders RetailBreach lab. Attackers can change them, so detection should also rely on behaviour (request rate, error ratio).

---

## Weak Password

- **Date:** December 18, 2026
- **Points:** 10
- **Type:** default / weak credentials
- **Tools:** web browser

### Context

A page protected by HTTP Basic authentication, managed by an administrator described as lacking imagination.

### What I learned

- **HTTP Basic authentication from the attacker's side:** the browser itself shows the login box, then sends the credentials Base64-encoded in the `Authorization` header (the same mechanism as the Root-Me Twitter challenge, seen from the network side).
- **Try default credentials before any brute force.** Default usernames and passwords left as they were at installation, or a password reused from the username, are the first guesses an attacker makes, by hand, in a few seconds.

### SOC perspective

- Default and weak credentials remain one of the most common initial access vectors (MITRE ATT&CK **T1078.001**, Default Accounts).
- Prevention: change every default credential at installation, enforce a password policy that bans passwords equal to the username or found in breach lists, add MFA and lockout or rate limiting on administration pages, and never expose admin interfaces to the Internet.
- Detection: failed logins on admin interfaces from external IPs, logins with generic account names (`admin`, `root`, `test`), and a success right after a short series of failures.

---

## PHP – Command Injection

- **Date:** December 18, 2026
- **Points:** 10
- **Type:** OS command injection
- **Tools:** web browser (form + view source)

### Context

A "ping service" takes an IP address in a form and shows the result. The goal is to divert it and read the application's source file.

### What I learned

- **The flaw in one line:** the PHP code pasted the form input straight into a shell command (`shell_exec("... ping -c 3 " . $_POST["ip"])`). Anything typed in the field becomes part of a bash command run on the server.
- **Shell separators chain commands:** `;` (always), `&&` (only if the first succeeds), `|` (pipe). Typing a valid IP, a separator, then a second command executed it on the server.
- **Method:** first prove the injection with a harmless command (`ls`, `whoami`), then read the target. On the way, I first ran the payload in my own Kali terminal before understanding that the injection belongs in the web form, on the remote server.
- **Two details that matter:** PHP code read through a web page is hidden by the browser (its tags look like HTML), so view source shows it; and Linux files starting with a dot are hidden from `ls` unless `-a` is used.

### SOC perspective

- Command injection gives remote code execution with the web server's rights (MITRE ATT&CK **T1190**, Exploit Public-Facing Application, then **T1059.004**, Unix Shell). From there an attacker reads secrets, drops a web shell or pivots.
- Prevention: never pass user input to a shell; use language functions instead of system commands, or strictly validate the input (here, an IP address only) and escape it (`escapeshellarg`). Run the web server with minimal rights.
- Detection: shell metacharacters (`;`, `&&`, `|`, backticks, `$(`) in form parameters, a WAF rule set such as the OWASP CRS, and on the host, the web server process spawning unexpected children (`sh`, `cat`, `whoami`, `curl`), which auditd or an EDR can flag.

---

## API – Broken Access

- **Date:** December 18, 2026
- **Points:** 15
- **Type:** broken object level authorization (BOLA / IDOR)
- **Tools:** Swagger UI, web browser

### Context

A note-taking platform built entirely on a REST API, documented with Swagger. Each user can store one private note. The goal is to check that notes really are private.

### What I learned

- **BOLA**, number one in the OWASP API Security Top 10: the API checks that the user is logged in, but not that the requested object belongs to them.
- **Map the API with its Swagger documentation:** list the routes, register, log in (the session is kept in a cookie), then look at how the API identifies objects. My profile revealed a sequential numeric user ID, so earlier accounts exist, the first one most likely the administrator.
- **Read where a parameter is actually sent.** The documented profile route took no ID at all and relied on the session, so changing the value I typed had no effect. Checking the generated request showed it.
- **Undocumented routes still exist.** Following REST conventions, a route reading a user by ID was reachable even though Swagger did not list it, and it returned another user's data without any ownership check.

### SOC perspective

- BOLA is invisible to most WAFs: each request is well formed and authenticated. Detection has to rely on behaviour.
- Detection: one session requesting many different object IDs in sequence (enumeration), access to objects not linked to the session's user, and calls to undocumented routes (compare API logs with the published specification).
- Prevention: an ownership check on every object access, server-side; random identifiers (UUIDs) instead of sequential ones to slow enumeration, without relying on them alone; and automated authorization tests in the API pipeline.

---

## Backup File

- **Date:** December 18, 2026
- **Points:** 15
- **Type:** sensitive file exposure
- **Tools:** web browser, text editor

### Context

A PHP login page, with a single hint: some files are generated automatically.

### What I learned

- **A `.php` file is executed, anything else is served as is.** Requesting `index.php` only returns the HTML it produces; a copy of the same file with another extension comes back as plain text, source code and secrets included.
- **Editors leave backups behind:** `file~` (emacs, gedit), `.file.swp` (vim swap file), `file.save` (nano after a crash), plus manual copies such as `.bak` or `.old`. Trying these names by hand on the page's URL recovered the backup, and the source revealed the login check and its credentials.
- My browser saved `index.php~` as `index.php_`, because `~` is not welcome in Windows file names.

### SOC perspective

- Prevention: never edit code directly on a production server; deploy from a repository through a pipeline; block backup and hidden file patterns at the web server (`~`, `.swp`, `.bak`, `.old`, `.save`, dotfiles); keep secrets out of source code.
- Detection: requests for these extensions in web logs, often in bursts generated by scanners (gobuster, nikto and similar wordlists include them), and any successful `200` response on one of them, which means a file really leaked.

---

## HTTP – Directory Indexing

- **Date:** December 18, 2026
- **Points:** 15
- **Type:** information disclosure (directory listing)
- **Tools:** web browser (view source)

### Context

A simple page whose source code holds the starting hint.

### What I learned

- **Directory indexing:** when a URL points to a folder with no index page, a misconfigured server lists every file it contains, including files never linked anywhere.
- **Look at the folder, not only the file.** The source code pointed to a file that turned out to be a decoy; removing the file name and browsing the parent folder exposed its listing, and a subfolder held credentials.
- Hints in comments can be traps, but the paths they reveal still map the site's structure.

### SOC perspective

- Directory listing turns any forgotten file (backups, exports, credentials) into a public download. It is a classic finding in vulnerability scans.
- Prevention: disable listing on the web server (`autoindex off` in Nginx, `Options -Indexes` in Apache), keep sensitive files outside the web root, and never store credentials in web-accessible files.
- Detection: requests on folder URLs that return an index page ("Index of /..."), and bulk downloads from a listed folder by a single client.

---

## HTTP – Headers

- **Date:** December 18, 2026
- **Points:** 15
- **Type:** HTTP header manipulation
- **Tools:** curl (Kali Linux)

### Context

A page that only reveals its content to an administrator, with the hint that a response holds more than its content.

### What I learned

- **Every HTTP response starts with headers** that the browser does not display. `curl -i` prints them before the body (`| head -15` keeps only the top), and in the browser they sit under *Response headers* in the developer tools, not *Request headers*.
- **A non-standard response header gave away the access logic:** the server announced the visitor's admin status in a custom header. Sending the same header back with `curl -H` and a "true"-like value was enough to be treated as an administrator.
- Third time today the same lesson: the server trusted a value the client controls (`X-Forwarded-For`, `User-Agent`, and now a custom header).

### SOC perspective

- Prevention: authorization must come from the server-side session, never from a header the client can set; remove debug or internal headers before production, as they leak logic and versions (`Server`, `X-Powered-By` and custom ones).
- Detection: incoming requests carrying internal or debug header names that normal clients never send are a strong signal of manual tampering.
