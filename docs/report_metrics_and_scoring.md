# Metrics and threat scoring (paper draft)

DRAFT by Claude, 23 Dec, from the instructor's comments: show the formulas for precision,
recall, F1 and accuracy, add charts, and show the threat-score equation. Marwan (metrics
and figures, experiments section) and Eissa (threat score, detection-logic section) adopt
it into their sections in their own words. Every number below comes from
`python -m logsight.figures`, which also redraws the figures in `docs/figures/`.

## 1. What we count

We score in two units, because each answers a different question.

- **Per attack** (`evaluation.score`). An attack is *detected* (TP) when at least one alert
  shares an event with it, and *missed* (FN) when none does. An alert that shares no event
  with any attack is a *false positive* (FP). This is what an analyst cares about: was each
  intrusion noticed? It has no true negatives, because "an attack that did not happen"
  cannot be counted.
- **Per login** (`evaluation.login_level`). Every successful SSH login is one case: attack
  (it is the success line of an attack) or benign. A login is flagged when any alert's
  evidence contains it. This unit has true negatives (TN), so accuracy can be computed.

## 2. Formulas

Written as LaTeX, which Word's equation editor (Alt + =) accepts as typed.

$$\text{Precision} = \frac{TP}{TP + FP}$$

$$\text{Recall} = \frac{TP}{TP + FN}$$

$$F_1 = \frac{2 \cdot \text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}}$$

$$\text{Accuracy} = \frac{TP + TN}{TP + TN + FP + FN}$$

In words: precision is the share of alerts that were real; recall is the share of attacks
that were caught; F1 is their harmonic mean, which is low if either one is low; accuracy is
the share of all logins labelled correctly. A division by zero counts as 0, so a detector
that raises no alerts earns no precision.

**Worked example** (rules R1 + R2 on held-out seed 101): TP = 41, FP = 21, FN = 19.
Precision = 41 / 62 = 0.66. Recall = 41 / 60 = 0.68. F1 = 2 x 0.66 x 0.68 / (0.66 + 0.68) = 0.67.

**Why accuracy alone misleads.** A dataset has about 940 successful logins, of which 60 are
attacks. A detector that never raises an alert labels 880 of 940 correctly: accuracy 0.94
with recall 0. The rules reach accuracy 0.96 while missing a third of the attacks. We
therefore report accuracy for completeness and judge the detectors on precision, recall
and F1.

## 3. Threat-score equation

Each alert gets a score from 0 to 100 that ranks it for analyst review. It is not a
probability that the account was compromised.

**R1, brute force then success** (f = failed password logins for the same user and IP in
the W = 300 s before the success; R1 fires when f >= N = 5):

$$S_{R1} = 40 + \min\big(5\,(f - N),\ 20\big)$$

**R2, denied then login** (d = firewall denials of the source IP in the 600 s before the
success; R2 fires when d >= D = 1):

$$S_{R2} = 30 + \min\big(5\,(d - D),\ 15\big)$$

**Both rules on the same login:** each of the two alerts gets +20.

$$S = S_{\text{rule}} + 20 \quad \text{if R1 and R2 fire on the same successful login}$$

**Decision tree:** p is the share of attack logins among the training logins that reached
the same leaf. The tree alerts only when p >= 0.5.

$$S_{DT} = \text{round}(100 \cdot p)$$

**Severity band:**

$$\text{band}(S) = \begin{cases} \text{low} & S < 40 \\ \text{medium} & 40 \le S < 60 \\ \text{high} & 60 \le S < 80 \\ \text{critical} & S \ge 80 \end{cases}$$

**Worked example:** 7 failed logins and 1 firewall denial before the same success.
S_R1 = 40 + min(5 x 2, 20) = 50, plus 20 = **70, high**. S_R2 = 30 + min(0, 15) = 30,
plus 20 = **50, medium**. The highest score the rules can reach is 40 + 20 + 20 = 80, so
"critical" needs R1 at full strength (9 or more failures) together with R2.

## 4. Figures

| Figure | Shows | Numbers |
|---|---|---|
| ![](figures/fig1_threat_score.png) **Fig. 1** | Threat score against the number of events, for each rule alone and with both rules on one login, over the four bands | Equation above |
| ![](figures/fig2_rules_vs_tree.png) **Fig. 2** | Rules vs decision tree on held-out seeds 101-103 (mean) | Rules P 0.66, R 0.68, F1 0.67, accuracy 0.96. Tree P 0.89, R 0.83, F1 0.86, accuracy 0.98. Never alerting: accuracy 0.94 |
| ![](figures/fig3_leave_one_out.png) **Fig. 3** | Tree recall when one attack type is left out of training | Nothing hidden 0.83; brute force 0.57; denied then login 0.65; slow brute force 0.67; distributed 0.68 |
| ![](figures/fig4_shap_importance.png) **Fig. 4** | Which features the tree relies on (mean absolute SHAP value) | fails_user_ip_5min 0.040, denies_ip_10min 0.039, fails_user_any_ip_10min 0.018, fails_user_ip_1h 0.011, failing_ips_user_10min 0.011, seconds_since_last_fail 0.006 |
| ![](figures/fig5_threshold_sweep.png) **Fig. 5** | Rules' precision, recall and F1 as N changes (W = 5 min), tuning seeds 1-3 | N = 3: 0.53 / 0.94 / 0.68. N = 4: 0.72 / 0.87 / 0.79. N = 5: 0.67 / 0.69 / 0.68 |

**Open point for Marwan and the team:** on the tuning seeds N = 4 gives a higher F1 (0.79)
than the current default N = 5 (0.68). The experiment protocol fixes N and W on tuning
seeds before the single held-out run, so this needs a decision before that run.

Latency against dataset size (Marwan's planned figure) is not drawn yet: it waits for the
fix to the latency dataset sizes.
