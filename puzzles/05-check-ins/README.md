# 05: Check-ins

**Level:** hard

Last week someone on 10.20.0.23 clicked a link in a phishing email. IT scanned the machine and said it was clean. Its traffic looks normal at a glance: a news site, update checks, a script from a CDN. Something on it still calls home, though.

**Question:** What's the IP address of the server it keeps calling?

Answer with an IPv4 address.

<details>
<summary>Hint 1</summary>

Statistics > Conversations > IPv4 shows who the workstation talks to and how much. The busiest one isn't the answer.
</details>

<details>
<summary>Hint 2</summary>

People don't read the news once a minute, every minute. Filter on one server at a time (`ip.addr == x.x.x.x && http.request`) and look at the time between requests.
</details>

Bonus, not checked: roughly how often does it check in?

Check your answer:

```
python check.py 05 "your answer"
```
