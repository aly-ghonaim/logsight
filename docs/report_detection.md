# Paper section: Detection logic, discussion and limitations

Owner: Abdullah Eissa (Member 3). DRAFT written with Claude on 30 Dec 2026. Abdullah to rewrite it
in his own words before it goes into the paper. `[cite]` marks a place for a paper from
`docs/related_work.md`, only after reading it.

## 1. Detection logic

LogSight uses two correlation rules. Each looks backwards in time from a successful SSH login,
because a login is the moment an attempt may have become an intrusion.

**R1, brute force then success.** R1 fires when a successful login follows at least N = 5 failed
password logins for the same user and the same IP address within W = 300 seconds. Usernames are
compared without upper and lower case. Rejected SSH keys do not count, because they are not
password guesses. `[cite]`

**R2, denied then login.** R2 fires when the firewall denied an IP address and the same address
logged in over SSH within the next 600 seconds. The denial must come first: a denial after the
login does not show that a block was bypassed. R2 needs both logs, so neither log could show this
pattern alone. `[cite]`

**Sliding window.** The window ends at each login. With fixed five-minute blocks, an attack with
three failures at 14:04 and two failures and the login at 14:06 would be split between two blocks,
and neither block would hold five failures. The sliding window keeps them together.

**Edge cases.** We decided both and test them:

- An event exactly on the window edge counts. One second later does not.
- Two logins after one brute force give two alerts, one per login, if both are inside the window.
  An analyst has to check each session.

Events with a missing required field are skipped, and the data-quality summary reports them.

## 2. Threat score

Every alert has a score that ranks it for review. It is not a probability. With f failed logins
and d firewall denials:

$$S_{R1} = 40 + \min(5(f - 5),\ 20) \qquad S_{R2} = 30 + \min(5(d - 1),\ 15)$$

If both rules fire on the same login, each alert gets 20 more points, because two independent logs
agree. The bands are low (below 40), medium (40-59), high (60-79) and critical (80 or more).

Example: 7 failed logins and 1 denial before one login. R1 = 40 + 10 + 20 = 70, high.
R2 = 30 + 0 + 20 = 50, medium. The rules reach critical only with 9 or more failures and a denial
before the same login: 40 + 20 + 20 = 80.

The caps stop one noisy source from pushing everything else down the list. The point values are our
own design choice. We did not derive them from data.

## 3. Discussion

**Final result.** We ran R1 and R2 with the frozen values N = 5 and W = 300 s on the held-out
seeds 101-103, which hold 180 attacks (`docs/experiment_log.md`, run 2):

| Attacks caught | Attacks missed | False alerts | Precision | Recall | F1 |
|---|---|---|---|---|---|
| 122 | 58 | 63 | 0.66 | 0.68 | 0.67 |

**Where the errors come from.** Every error belongs to one of four situations:

| Situation | What happened | Why |
|---|---|---|
| Slow brute force | 28 of 30 missed | Guesses 45-90 s apart rarely put 5 failures inside 300 s |
| Distributed brute force | 30 of 30 missed | R1 counts per IP, and no single IP reaches 5 |
| User who mistypes 5-6 times | 30 false alerts | It looks the same as fast guessing |
| Office sharing one IP (NAT) | 33 false alerts | R2 sees one address, not two people. In 3 of them an ordinary user's login was also involved |

These four cases were built to be hard for the rules, so the headline score depends on how many of
them the generator adds. The rules caught every ordinary brute-force and denied-then-login attack.

**Choosing the threshold.** On the tuning seeds 1-3 (run 1):

| N | W | Precision | Recall | F1 |
|---|---|---|---|---|
| 5 (used) | 300 s | 0.67 | 0.69 | 0.68 |
| 4 | 300 s | 0.72 | 0.87 | 0.79 |
| 4 (best) | 360 s | 0.73 | 0.89 | 0.80 |

We kept N = 5 and W = 300 s although N = 4 and W = 360 s scored better. The sweep was run after the
code freeze, one day before submission, and changing the rule then was too risky. Lowering N is
future work. Part of the gain also comes from our generator: its ordinary forgetful users fail only 1
to 3 times, so with W = 300 s, N = 4 adds no false alerts compared with N = 5. Real users may fail 4
times, and then N = 4 would raise more false alerts than this table shows.

**Compared with the decision tree.** On the same held-out seeds the tree reached precision 0.89,
recall 0.83 and F1 0.86. The rules score lower, but anyone can check their score by hand, and they
need no training data.

**False positives and alert fatigue.** A false alert costs an analyst time, and many of them can hide
a real one. `[cite]` LogSight does not remove these false alerts. It makes them quicker to check: each
alert states its reason and shows the original log lines.

## 4. Limitations

- **Success from another IP.** If the attacker guesses from one address and logs in from another,
  R1 misses it.
- **Slow and distributed guessing.** See the table above. Counting failures per user across all
  addresses could help, but it could also raise more false alerts. We did not build it.
- **Forgotten passwords.** R1 cannot tell a forgetful user from an attacker.
- **Shared addresses.** R2 cannot tell two people behind one NAT address apart.
- **Same-second events.** The two logs share no line order, so R2 ignores a denial in the same second
  as the login.
- **Our own data.** The same team wrote the generator and the rules, so good scores partly show that
  the code matches our own design.
- **Held-out seeds.** Seeds 101-103 were first scored on 16 December, when the rules were compared with
  the decision tree, so the final run was not a completely first look at them. N and W have not
  changed since then.
- **Clean, synthetic logs.** We have no evidence yet of how the rules behave on real logs.
