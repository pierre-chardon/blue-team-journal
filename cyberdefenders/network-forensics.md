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
