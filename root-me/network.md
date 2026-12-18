# Root-Me – Network

Notes on the Network category challenges of [Root-Me](https://www.root-me.org). No flags or step-by-step solutions: only the approach and the lessons learned.

---

## FTP – Authentication

- **Date:** December 15, 2026
- **Points:** 5
- **Type:** network capture analysis (`.pcap`)
- **Tool:** Wireshark

### Context

A network capture contains an authenticated file transfer over FTP. The goal is to recover the password used by the user.

### What I learned

- FTP (1971) sends all its commands **in cleartext**, credentials included. Anyone able to listen on the network can read them.
- In Wireshark, a display filter isolates a protocol, so you can read the commands the client sends to the server.
- Reading a packet: **destination port 21** points to the FTP server; the **source port** is an ephemeral port picked by the client. That tells you which side is the client and which is the server.
- FTP is a text protocol: each command ends with a line break (`\r\n`).

### SOC perspective

- Typical alert: *credentials sent in cleartext over an unencrypted protocol*.
- Questions to ask: which account is exposed? Which client, which server? Does the traffic leave the internal network?
- Remediation: reset the exposed password, replace FTP with **SFTP** or **FTPS**, block port 21 wherever it isn't needed.

---

## TELNET – Authentication

- **Date:** December 15, 2026
- **Points:** 5
- **Type:** network capture analysis (`.pcap`)
- **Tool:** Wireshark (Follow TCP Stream)

### Context

A network capture contains a Telnet session. The goal is to recover the user's password.

### What I learned

- Like FTP, Telnet encrypts **nothing**: the whole session, password included, travels in cleartext.
- The catch: in interactive mode, each typed character often goes out in **its own packet**, and the server may send it back as an **echo**. Reading packets one by one isn't enough: you have to rebuild the conversation.
- Wireshark's **Follow TCP Stream** reassembles the whole session into a readable dialogue. It's the go-to tool for understanding an application-level exchange.

### SOC perspective

- Telnet on a corporate network in 2026 is a finding in itself: it often points to old or misconfigured equipment (switch, router, IoT device).
- Remediation: disable Telnet, replace it with **SSH**, and monitor port **23** to catch any remaining use.

---

## ETHERNET – Frame

- **Date:** December 15, 2026
- **Points:** 5
- **Type:** manual decoding of a raw frame (hexadecimal)
- **Tools:** none for the parsing (done by hand), then CyberChef

### Context

A raw Ethernet frame is given as a hex dump, with no capture file and no Wireshark. The goal is to extract the interesting data it carries.

### What I learned

- A frame is a set of **nested envelopes**: each layer adds its own header in front of the data of the layer above. Decoding means opening them one by one, from the outside in.
- Reading hex: **two hex characters = one byte**. Line breaks in a dump mean nothing; the frame is one continuous stream of bytes.
- Each header **announces the next one**:
  - the Ethernet **EtherType** (bytes 13–14): `08 00` = IPv4, `86 dd` = IPv6;
  - the IPv6 **Next Header** field: `06` = TCP, `11` = UDP.
- Header sizes: Ethernet is 14 bytes, IPv6 is a fixed 40 bytes (unlike IPv4), and TCP is **variable**: its length is given by the *data offset* field (first hex digit of the 13th TCP byte × 4). Here, TCP options made it 32 bytes instead of 20.
- The destination port identifies the application: port 80, so HTTP, a cleartext protocol.
- The HTTP request carried credentials that were only **encoded**, not encrypted. Encoding has no key: anyone can reverse it instantly.

### SOC perspective

- **Encoding is not encryption.** An authentication scheme that only encodes credentials offers no protection without TLS: on plain HTTP, it is as good as cleartext.
- Alert to look for: authentication headers sent over port 80 instead of 443.
- Remediation: enforce HTTPS, retire weak authentication schemes, reset any credentials seen in cleartext.
- Being able to read a frame by hand means understanding what Wireshark shows, and being able to spot when a tool misparses something.

---

## Kerberos – Authentication

- **Date:** December 15, 2026
- **Points:** 10
- **Type:** network capture analysis (`.pcap`) + offline password cracking
- **Tools:** Wireshark, hashcat (Kali Linux)

### Context

The SOC team of a fictional company asks for help with a suspicious Kerberos logon. From a network capture, the goal is to identify the user and recover their password.

### What I learned

- **How a Kerberos logon unfolds** in Active Directory, as seen on the wire (port 88):
  1. a first `AS-REQ` without proof of identity;
  2. the KDC answers `PREAUTH_REQUIRED`;
  3. a second `AS-REQ` with **pre-authentication**: a timestamp encrypted with a key derived from the user's password (`PA-ENC-TIMESTAMP`);
  4. `AS-REP` returns the TGT; `TGS-REQ` / `TGS-REP` request a service ticket; the client then uses it (here, an SMB session).
- **Why pre-authentication can be attacked:** the encrypted timestamp never reveals the password, but anyone who captures it can test candidate passwords **offline**, with no lockout and no logs on the domain controller.
- The fields that matter: the **etype** (encryption type), the **cname** (user) and the **realm** (domain). With AES (etype 17/18), the user and realm act as a **salt**, so they must be copied exactly, case included.
- Building the hash in the format the cracking tool expects, by matching each field of the tool's example hash.
- Two terminal lessons learned the hard way:
  - an unquoted or double-quoted `$` in a shell command is expanded as a variable: use single quotes or an editor to write hashes to a file;
  - hashcat treats a missing file name as a literal hash, which produces a misleading parsing error: check paths first.
- The flag format expected the **userPrincipalName** (`user@domain`), not just the username.

### SOC perspective

- **Strong encryption does not save a weak password.** The exchange used AES256, the best Kerberos offers, yet a common password fell in seconds from a public wordlist. AES only slows each guess down (thousands of key-derivation iterations), it does not make a weak password safe.
- What to watch on the domain controller: repeated pre-authentication failures (event ID 4771), unusual `AS-REQ` volumes, and requests downgraded to RC4 (etype 23) where AES is expected.
- Remediation: a password policy that bans passwords found in breach lists, long passphrases for users, reset of any exposed account, and protection of network segments where Kerberos traffic could be captured.

---

## Twitter Authentication

- **Date:** December 16, 2026
- **Points:** 5
- **Type:** network capture analysis (`.pcap`)
- **Tools:** Wireshark, CyberChef

### Context

A capture contains an authentication to a web service. The goal is to recover the password that was sent.

### What I learned

- **HTTP Basic authentication is encoding, not encryption.** The browser sends `Authorization: Basic <value>`, where the value is simply `user:password` in Base64. Anyone who sees the request can reverse it instantly, with no key.
- **Encoding, encryption and hashing are three different things:** encoding is reversible by anyone (Base64), encryption is reversible only with a key (AES), and hashing is designed to be one-way (bcrypt, Argon2). Passwords should be stored hashed, and sent only over an encrypted channel.
- **Copy data exactly.** My first decode ended with a stray character because I had copied the trailing `\r\n` of the HTTP header along with the value. Since `r` and `n` are valid Base64 characters, the decoder accepted them and produced garbage. One extra character is enough to break a decode, a hash or an IOC search.

### SOC perspective

- `Authorization: Basic` over plain HTTP (port 80) is an immediate finding: credentials are exposed to anyone on the path. Basic auth is only acceptable over TLS.
- In proxy or IDS logs, look for Basic auth headers on non-TLS traffic, and treat any credentials seen in cleartext as compromised: reset them.

---

## IP – Time To Live

- **Date:** December 16, 2026
- **Points:** 15
- **Type:** network capture analysis (`.pcap`)
- **Tools:** Wireshark

### Context

A capture contains a series of pings sent with increasing TTL values. The goal is to find the TTL needed to reach the target host.

### What I learned

- **The TTL is a hop counter, not a time.** Each router decrements it by 1; when it reaches 0, the router drops the packet and sends back an ICMP error. This is exactly how `traceroute` maps a path.
- **Reading the ICMP types:** Echo Request (type 8) is the ping sent, Echo Reply (type 0) means the target answered, and Time-to-live exceeded (type 11) means the packet died on the way.
- **Method:** filter on `icmp`, find the first Echo Reply, match it to its Echo Request through the sequence number, then read the TTL in the IP header of the request.
- **Trap avoided:** read the TTL of the packet that was sent, not the one of the reply, which starts from the target's own default value.

### SOC perspective

- Bursts of ICMP Time-to-live exceeded messages, or pings with steadily increasing TTLs, are the signature of a traceroute: often harmless, but also an attacker's first step to map the network.
- The TTL of incoming packets also gives a rough OS fingerprint (Linux usually starts at 64, Windows at 128), which helps spot a host that does not match its expected profile.

---

## DNS – Zone Transfer

- **Date:** December 16, 2026
- **Points:** 15
- **Type:** live DNS reconnaissance
- **Tools:** dig (Kali Linux)

### Context

A DNS server, listening on a non-standard port, is authoritative for a domain. The goal is to retrieve a secret hidden in the zone.

### What I learned

- **A DNS zone** is the set of records for a domain: A / AAAA (name to IP), MX (mail servers), NS (name servers), CNAME (aliases), TXT (free text), with an SOA record marking the start and end of the zone.
- **Zone transfer (AXFR)** is a legitimate feature: it replicates the whole zone from the primary server to its secondaries, for redundancy.
- **The misconfiguration:** when the server accepts AXFR from anyone instead of only its secondaries, a single query hands over the complete map of the domain.
- **Building a `dig` query** from three parts: the server to ask (`@server`), the domain, and the query type, plus `-p` for a non-standard port. Without a type, dig only asks for an A record.
- Free-text records (TXT) are a classic place to leave information that should never be public.

### SOC perspective

- An open zone transfer is a reconnaissance gift: every subdomain and internal host (dev, vpn, admin...) becomes visible, including the ones never meant to be exposed.
- Remediation: restrict AXFR to the IPs of the secondary servers (`allow-transfer` in BIND), ideally authenticated with TSIG keys.
- Detection: alert on AXFR requests coming from any IP that is not a known secondary server, and review TXT records for sensitive content.

---

## CISCO – Password

- **Date:** December 16, 2026
- **Points:** 15
- **Type:** configuration file analysis + hash verification
- **Tools:** Cisco type 7 decoder, openssl (Kali Linux)

### Context

A Cisco router configuration file is provided. The goal is to recover the `enable` password, which grants full administrative access.

### What I learned

- **Cisco password types are not equal:**
  - **type 0:** cleartext;
  - **type 7:** a XOR with a fixed key that is public and identical on every Cisco device. It is obfuscation, reversible instantly, not protection;
  - **type 5:** salted MD5 (md5crypt, format `$1$salt$hash`), a real one-way hash;
  - types 8 and 9 (PBKDF2, scrypt) are the modern, recommended ones.
- **Weak passwords leak information about strong ones.** Decoding the type 7 passwords revealed a naming pattern shared by the administrator. That pattern gave a strong candidate for the type 5 hash, without any wordlist.
- **Verify, don't guess:** rehash the candidate with the same salt (`openssl passwd -1 -salt <salt> '<candidate>'`) and compare it with the stored hash. You never go from the hash back to the password; you hash candidates and compare.
- My mistake on the way: I first fed the stored hash to openssl as if it were the password. The input must always be the cleartext candidate.

### SOC perspective

- Any type 7 or type 0 password in a configuration should be treated as compromised: configs end up in backups, tickets and Git repositories.
- Password reuse and predictable patterns break strong hashing: once one password is known, the others follow.
- Remediation: `service password-encryption` is not enough; use `enable algorithm-type scrypt secret` (type 9), unique passwords, and centralised authentication (TACACS+ / RADIUS). Keep network device configs out of shared storage.

---

## LDAP – Null Bind

- **Date:** December 16, 2026
- **Points:** 15
- **Type:** live directory reconnaissance
- **Tools:** ldapsearch (Kali Linux)

### Context

An LDAP directory is exposed on the network. An intruder has set up a new branch somewhere under the root. The goal is to read its data without any credentials and recover an email address.

### What I learned

- **LDAP basics:** a directory is a tree of entries. A **DN** (Distinguished Name) is the path to a node, read from right to left: `dc` (domain components) form the root, `ou` (organizational units) are branches, and entries hold attributes (`uid`, `cn`, `mail`...).
- **Bind types:** authenticated (user + password), unauthenticated (user, no password) and **null bind** (no user, no password), which is anonymous access.
- **`ldapsearch` essentials:** `-x` for a simple bind (null bind when no user is given), `-H ldap://host:port` for the server, `-b` for the search base.
- **ACLs are applied per branch.** The anonymous bind was refused at the root (`50 Insufficient access`), yet a specific branch was readable. Since the root could not be listed, the branch DN had to be inferred from the context and used directly as the search base.
- Reading an error message carefully is part of the method: "insufficient access" meant the bind worked and only the scope was wrong.

### SOC perspective

- Anonymous LDAP access exposes users, emails, groups and sometimes descriptions holding passwords: a ready-made target list for phishing or password spraying.
- An access denied at the root does not mean the directory is safe: every branch has its own rules and needs auditing.
- Remediation: disable anonymous binds (on Active Directory, check the dsHeuristics setting and LDAP signing / channel binding), and restrict any branch that must stay public.
- Detection: monitor anonymous binds and broad searches (`(objectClass=*)` on large scopes) from unexpected hosts.

---

## Bluetooth – Unknown File

- **Date:** December 16, 2026
- **Points:** 15
- **Type:** file identification + Bluetooth capture analysis
- **Tools:** `file`, Wireshark, `sha1sum` (Kali Linux)

### Context

A file with a meaningless `.bin` extension was recovered from a hacker's computer. It comes from an exchange between a computer and a phone. The goal is to identify the phone: its Bluetooth address and its name.

### What I learned

- **Identify before opening.** `file` ignores the extension and reads the first bytes (the magic number). Here it revealed a **BTSnoop** log, the format Android and other systems use to record Bluetooth HCI traffic, which Wireshark opens natively.
- **HCI** (Host Controller Interface) is the link between the operating system and the Bluetooth chip: the capture shows the commands the computer sends and the events the chip returns.
- When a computer connects to a device, it asks for its name: the **Remote Name Request Complete** event holds both the device address and its name. The capture also contains the computer's own address, so the two must not be confused.
- **The OUI** (first three bytes of a MAC address) identifies the manufacturer. Wireshark resolved it automatically, and it matched the model reference found in the device name: two independent clues confirming each other.
- `echo -n` when hashing a string: without `-n`, a hidden newline changes the hash. Testing the command on the example from the statement first is a cheap way to validate the method.

### SOC perspective

- Bluetooth logs and pairing records are forensic artefacts: they tie a computer to specific devices (make, model, address), which helps reconstruct who connected what and when.
- A file's extension proves nothing: an analyst always checks the real format before drawing conclusions, as attackers often rename files to hide them.

---

## SNMP – Authentication

- **Date:** December 16, 2026
- **Points:** 35
- **Type:** network capture analysis (`.pcap`) + offline password cracking
- **Tools:** Wireshark, hashcat, a small Python script (Kali Linux)

### Context

A capture contains SNMP traffic between a manager and a network device. The goal is to recover the user's authentication password.

### What I learned

- **SNMPv3 replaces community strings with the USM model:** a username plus separate options for **authentication** (an HMAC signature) and **privacy** (encryption). "v3" does not mean encrypted.
- **Reading `msgFlags` as a bit field:** `0x01` auth, `0x02` privacy, `0x04` reportable. The capture used `authNoPriv`: messages were signed but readable in cleartext. The first exchange without security was the **engine ID discovery**.
- **The password never travels.** RFC 3414 repeats it to fill 1 MB, hashes it, localizes the key with the agent's engine ID, then signs each message with a 12-byte HMAC computed over the message with the signature field set to zeros. Capturing one signed packet is enough to test candidates offline.
- **Building the hashcat input** (mode 25000) from the packet hex, the engine ID and the signature, with the signature zeroed inside the packet. Two pitfalls: a field length limit in hashcat's format (the message ID), and copying a clean hex stream instead of a hex dump.
- **Read the tool's warnings.** rockyou and the dictionary provided by Root-Me both came back exhausted. The reason was in hashcat's first lines: its kernel only accepts passwords of 8 characters or more, so a third of the dictionary was silently rejected. A short Python script implementing RFC 3414 without that limit (validated first on hashcat's own example hash) found the password.
- **Read the challenge resources before a 4-hour brute force:** the intended wordlist was listed there.

### SOC perspective

- SNMPv3 in `authNoPriv` still exposes everything the device reports (configuration, interfaces, routes): use `authPriv` with AES.
- A short or dictionary password breaks the protection entirely, whatever the hash algorithm: the deliberate 1 MB key derivation only slows each guess down.
- Remediation: long random SNMP passwords, SHA-2 based authentication where supported, SNMP restricted to a management network with ACLs, and SNMP v1/v2c disabled.

---

## NTLM – Authentication

- **Date:** December 18, 2026
- **Points:** 10
- **Type:** network capture analysis (`.pcap`) + offline password cracking
- **Tools:** Wireshark, hashcat (Kali Linux)

### Context

A SOC team flags a suspicious NTLM authentication over SMB. From the capture, the goal is to recover the user's password.

### What I learned

- **NTLM in three messages:** NEGOTIATE (the client asks to authenticate), CHALLENGE (the server sends an 8-byte random challenge) and AUTH (the client answers with its user, domain and a response computed from the challenge and its password hash). The password never travels.
- **Building a NetNTLMv2 hash** (hashcat mode 5600): `User::Domain:ServerChallenge:NTProofStr:Blob`. The server challenge comes from the CHALLENGE message; the NTProofStr is the first 16 bytes of the NTLMv2 response, and the blob is everything after it.
- **The username's case does not matter for cracking:** NTLMv2 uppercases the username before computing the hash. The flag still expected the userPrincipalName in its usual form (`user@dns-domain`).
- **Speed comparison:** about 625,000 guesses per second here, against about 600 for SNMPv3 two days earlier. The SNMP key derivation hashes 1 MB per guess; NetNTLMv2 only runs a few HMAC-MD5. A weak password fell in about a second.
- This is the other half of the CyberDefenders PoisonedCredentials lab: there, a victim's NTLM authentication was captured by a rogue host; here, the captured exchange is cracked offline.

### SOC perspective

- Any captured NetNTLMv2 exchange gives an attacker unlimited offline guesses, without lockouts or logs: password strength is the only protection.
- Prevention: disable LLMNR/NBT-NS to stop easy captures, require SMB signing against relay, restrict or audit NTLM through Group Policy and prefer Kerberos, and ban breached passwords.
- Detection: NTLM authentications from unexpected hosts (event ID 4624 with authentication package NTLM, logon type 3), and NTLM use where Kerberos is expected.

---

## Key takeaway from this series

Legacy protocols (FTP, Telnet, plain HTTP) were designed before network confidentiality was a concern. Spotting them in a capture, whether in Wireshark or in a raw hex dump, and explaining why they are a problem is one of an analyst's basic reflexes.
