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

## Key takeaway from this series

Legacy protocols (FTP, Telnet, plain HTTP) were designed before network confidentiality was a concern. Spotting them in a capture, whether in Wireshark or in a raw hex dump, and explaining why they are a problem is one of an analyst's basic reflexes.
