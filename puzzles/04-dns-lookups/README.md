# 04: Lots of lookups

**Level:** medium

The data loss prevention tool didn't flag anything from 10.20.0.44: no uploads, no email attachments, no USB drives. Still, someone outside the company now has a copy of a file that was on that machine.

**Question:** What was the name of the file that left the network?

Answer with the file name. For example: `report.xlsx`.

<details>
<summary>Hint 1</summary>

Look at the DNS queries (`dns.flags.response == 0`). One domain gets far more lookups than any other, and the names don't look like anything a person would type.
</details>

<details>
<summary>Hint 2</summary>

The first label of each of those names is a piece of data in base32. The second label numbers the pieces. Put them in order, join them, and decode. CyberChef's "From Base32" works, and so does Python's `base64.b32decode` once you uppercase the text and add `=` padding.
</details>

Check your answer:

```
python check.py 04 "your answer"
```
