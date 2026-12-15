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

## Key takeaway from this series

Legacy protocols (FTP, Telnet, plain HTTP) were designed before network confidentiality was a concern. Spotting them in a capture, whether in Wireshark or in a raw hex dump, and explaining why they are a problem is one of an analyst's basic reflexes.
