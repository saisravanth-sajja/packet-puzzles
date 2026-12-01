# 01: The password that worked

**Level:** easy

A user at 10.20.0.31 called the helpdesk this morning. They couldn't get into the backup account on the internal FTP server, tried a few passwords, and then it suddenly worked. Nobody is sure which one they ended up using.

**Question:** Which password got them in?

Answer with the password exactly as it was sent.

<details>
<summary>Hint 1</summary>

FTP sends everything in plain text, logins included. Start with the display filter `ftp`.
</details>

<details>
<summary>Hint 2</summary>

Look at what the server sends back after each `PASS` command. 230 means the login worked, 530 means it didn't.
</details>

Check your answer:

```
python check.py 01 "your answer"
```
