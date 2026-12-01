# 06: Heavy upload

**Level:** hard

The firewall logged an unusual amount of outbound traffic from 10.20.0.57. All of it was HTTPS, so there's no way to see what was sent, only where it went and how much.

**Question:** Which website (hostname) did 10.20.0.57 upload the most data to?

Answer with the hostname. For example: `www.example.com`.

<details>
<summary>Hint 1</summary>

Statistics > Conversations > TCP, then sort by the bytes going from 10.20.0.57 to the server. One connection stands out.
</details>

<details>
<summary>Hint 2</summary>

TLS hides the content but not the name. The client sends it in the Client Hello: try `tls.handshake.extensions_server_name`.
</details>

Check your answer:

```
python check.py 06 "your answer"
```
