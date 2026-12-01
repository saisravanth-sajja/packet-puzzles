# 02: What's listening?

**Level:** easy

Late in the evening, something on the network started poking at the app server, 10.20.0.15. Before working out who did it, find out what they learned.

**Question:** Which TCP ports on 10.20.0.15 are open?

Answer with the port numbers, lowest first, separated by commas. For example: `21,25,110`.

<details>
<summary>Hint 1</summary>

An open port answers a SYN with a SYN/ACK. A closed port answers with a RST.
</details>

<details>
<summary>Hint 2</summary>

`tcp.flags.syn == 1 && tcp.flags.ack == 1` shows every SYN/ACK in the capture. Check that each one came from 10.20.0.15.
</details>

Bonus, not checked: a few ports got no reply at all. What does that tell you about them?

Check your answer:

```
python check.py 02 "your answer"
```
