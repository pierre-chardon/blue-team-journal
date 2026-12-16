# CyberDefenders – Network Forensics

Blue team labs from [CyberDefenders](https://cyberdefenders.org), worked in Wireshark on real-looking incident captures. Answers are not published: these notes cover the method and the lessons.

---

## PoisonedCredentials (LLMNR / NBT-NS poisoning)

- **Date:** December 16, 2026
- **Level:** easy – 5 questions
- **Tools:** Wireshark

### Scenario

A capture from a Windows network where an attacker abused name-resolution fallback protocols to steal credentials, then reused them to reach another machine.

### The attack chain, as seen on the wire

1. **A typo triggers the fallback.** Users mistype share or printer names. DNS cannot resolve them, so Windows asks the whole local network through **LLMNR** (UDP 5355, multicast 224.0.0.252) and **NBT-NS**.
2. **Poisoning.** A rogue host answers every such query with "that's me". This is what tools like Responder do. Legitimately, nobody should answer a name that does not exist: any response is the tell.
3. **Credential capture.** The victim connects to the "share" over SMB and authenticates with **NTLM**. The `Session Setup` exchange reveals the account, domain and host name in cleartext, plus a hash the attacker can crack offline or relay.
4. **Lateral movement.** The attacker reuses the stolen account and becomes the SMB client, connecting to another workstation.

### Method and Wireshark filters

- `llmnr || nbns` to see the queries and spot the mistyped names; `ip.src == <host>` to tie each query to a machine.
- Filter on the rogue host as **source** of LLMNR responses: the destinations are the poisoned victims.
- When `ntlmssp` showed nothing useful, I pivoted on the attacker's IP (`ip.addr == <rogue> && tcp`), then `smb2.cmd == 1` for the Session Setup packets.
- To name the machine the attacker reached: the server's **NetBIOS computer name** in the `NTLMSSP_CHALLENGE`, cross-checked with the `\\HOST\share` path of the Tree Connect request.
- Switching perspective mattered: first the attacker plays the **server** (victims come to it), then the **client** (it connects out with stolen credentials).

### SOC perspective

- **Prevention:** disable LLMNR (GPO "Turn off multicast name resolution") and NetBIOS over TCP/IP, require **SMB signing** to stop NTLM relay, and move away from NTLM where possible.
- **Detection:** LLMNR/NBT-NS responses coming from a host that is not a DNS server, one host answering many different names, and NTLM logons (event ID 4624, logon type 3) from an unusual source to sensitive machines.
- **Response:** reset the exposed account, isolate the rogue host, and check what the attacker accessed on the target machine.
- MITRE ATT&CK: **T1557.001** (LLMNR/NBT-NS Poisoning and SMB Relay), followed by **T1021.002** (SMB/Windows Admin Shares) for the lateral movement.

---

## RetailBreach (web application attack)

- **Date:** December 16, 2026
- **Level:** easy – 7 questions
- **Tools:** Wireshark

### Scenario

An online shop sees late-night admin logins and customer account anomalies. From a capture of web traffic, the goal is to rebuild how the attacker got in and what they did.

### The attack chain, as seen on the wire

1. **Reconnaissance:** a directory brute force against the site, recognisable by its burst of requests, mostly 404s, and by the tool's default User-Agent.
2. **Stored XSS:** a script posted in a user-content form. It reads `document.cookie` and sends it to an external server.
3. **Session hijacking:** when an admin views the poisoned page, their session cookie leaks. The attacker reuses it and becomes the admin, without any password.
4. **Path traversal / LFI:** with admin access, the attacker abuses a script that displays files, using `../` sequences to read a sensitive system file outside the web root.

### Method and Wireshark filters

- Start with an overview before reading packets: **Statistics → Conversations** to spot the noisy client, **Statistics → HTTP → Requests** to see the enumerated paths.
- `http.request` plus a **User-Agent** column (right click → *Apply as Column*) to name the tool.
- `http.request.method == "POST"` and `http contains "script"` to find the injection; the *HTML Form URL Encoded* section shows the decoded fields.
- The **Referer** header revealed which page carried the payload; then `http.request.uri contains "<page>" && ip.src != <attacker>` gave the victim's first visit.
- **View → Time Display Format → UTC Date and Time of Day** for absolute timestamps.
- The stolen token was confirmed from both sides: in the exfiltration URL and in the attacker's later `Cookie` headers.

### SOC perspective

- **Detection:** bursts of 404s from one IP and known tool User-Agents; `<script>` or `../` in parameters; requests to unknown external hosts carrying cookie-like strings; the same session ID used from two IPs and two User-Agents within minutes.
- **Prevention:** output encoding and a Content Security Policy against XSS; `HttpOnly` and `Secure` on session cookies; an allowlist of files in any viewer script; a WAF with the OWASP CRS, which flags both the script tag and the traversal pattern.
- **Response:** invalidate the admin sessions server-side (a password reset alone leaves the stolen session valid), remove the stored payload, and review what the attacker read through the traversal.
- This mirrors my final project, where ModSecurity with the OWASP CRS and custom Wazuh rules (T1595 active scanning, T1083 file discovery) covered the same steps from the defender's side.
- MITRE ATT&CK: **T1595.003** (Wordlist Scanning), **T1189 / T1059.007** (JavaScript execution through the web page), **T1539** (Steal Web Session Cookie), **T1083** (File and Directory Discovery).
