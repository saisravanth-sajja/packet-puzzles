# 03: Two gateways

**Level:** medium

People in a small office say the network got slow after lunch. The router is 192.168.10.1.

**Question:** One device on this network is pretending to be the router. What is that device's own IP address?

Answer with an IPv4 address. For example: `192.168.10.5`.

<details>
<summary>Hint 1</summary>

Filter on `arp`, then open Analyze > Expert Information. Wireshark notices when two MAC addresses claim the same IP.
</details>

<details>
<summary>Hint 2</summary>

Once you know the impostor's MAC address, look for ARP requests it sent. A request carries the sender's real IP.
</details>

Bonus, not checked: once traffic started flowing through the impostor, what did it get to see?

Check your answer:

```
python check.py 03 "your answer"
```
