# Related work

Three peer-reviewed sources per member. Open and read a paper before citing it,
then replace the draft note with two sentences in your own words.

## Member 3: brute-force detection, event correlation, alert fatigue

Suggested by a web search with Claude on 30 Dec 2026; titles, authors and DOIs were checked against
the Crossref registry. Nobody has read them yet. Abdullah to open and read each one, tick it, and
write two sentences in his own words, or replace it.

### 1. Javed and Paxson (2013)

Mobin Javed, Vern Paxson. "Detecting stealthy, distributed SSH brute-forcing." *Proceedings of the
2013 ACM SIGSAC Conference on Computer and Communications Security (CCS '13)*, 85-96.
DOI: [10.1145/2508859.2516719](https://doi.org/10.1145/2508859.2516719)

- [ ] Read by Abdullah
- Note: pending, in Abdullah's own words.

### 2. Kotenko, Gaifulina and Zelichenok (2022)

Igor Kotenko, Diana Gaifulina, Igor Zelichenok. "Systematic Literature Review of Security Event
Correlation Methods." *IEEE Access*, 10, 43387-43420.
DOI: [10.1109/ACCESS.2022.3168976](https://doi.org/10.1109/ACCESS.2022.3168976)

- [ ] Read by Abdullah
- Note: pending, in Abdullah's own words.

### 3. Tariq, Baruwal Chhetri, Nepal and Paris (2025)

Shahroz Tariq, Mohan Baruwal Chhetri, Surya Nepal, Cecile Paris. "Alert Fatigue in Security
Operations Centres: Research Challenges and Opportunities." *ACM Computing Surveys*, 57(9), 1-38.
DOI: [10.1145/3723158](https://doi.org/10.1145/3723158)

- [ ] Read by Abdullah
- Note: pending, in Abdullah's own words.

## Member 4: evaluating detection systems, and SOC analyst workflow

The draft notes below were written with Claude from summaries of the papers.
They are not yet in Marwan's words.

### 1. Axelsson (2000)

Stefan Axelsson. "The base-rate fallacy and the difficulty of intrusion detection."
*ACM Transactions on Information and System Security*, 3(3), 186-205.
DOI: [10.1145/357830.357849](https://doi.org/10.1145/357830.357849)

- [ ] Read by Marwan
- Draft note: Real intrusions are rare, so even a small false alarm rate means
  most alarms are false. That is why LogSight reports precision as well as
  recall, and why a score on data full of attacks flatters a detector.

### 2. Arp et al. (2022)

Daniel Arp, Erwin Quiring, Feargus Pendlebury, Alexander Warnecke, Fabio
Pierazzi, Christian Wressnegger, Lorenzo Cavallaro, Konrad Rieck. "Dos and
Don'ts of Machine Learning in Computer Security." *31st USENIX Security
Symposium*, 3971-3988. No DOI:
[USENIX page](https://www.usenix.org/conference/usenixsecurity22/presentation/arp)

- [ ] Read by Marwan
- Draft note: The authors describe ten pitfalls, including choosing thresholds on
  the test set and evaluating only in a lab. LogSight uses no machine learning,
  but the first is why we tune on seeds 1-3 and test once on 101-103, and the
  second is a limitation we have to state.

### 3. Alahmadi, Axon and Martinovic (2022)

Bushra A. Alahmadi, Louise Axon, Ivan Martinovic. "99% False Positives: A
Qualitative Study of SOC Analysts' Perspectives on Security Alarms." *31st
USENIX Security Symposium*, 2783-2800. No DOI:
[USENIX page](https://www.usenix.org/conference/usenixsecurity22/presentation/alahmadi)

- [ ] Read by Marwan
- Draft note: SOC practitioners reported that many "false positives" are real
  triggers with a legitimate explanation, and that good alarms must be
  explainable and carry context. Our dashboard shows each alert's reason and
  original records to support that check.

## Member 2: log parsing and normalisation

Tick a paper after reading it.

### 1. He, Zhu, Zheng and Lyu (2017)

Pinjia He, Jieming Zhu, Zibin Zheng, Michael R. Lyu. "Drain: An Online Log Parsing
Approach with Fixed Depth Tree." *IEEE International Conference on Web Services
(ICWS)*, 33-40. DOI: [10.1109/ICWS.2017.13](https://doi.org/10.1109/ICWS.2017.13)

- [ ] Read by Badrawy
- Note: Drain reads log lines as they arrive and groups similar ones, using a tree with a
  fixed depth. It had the best accuracy on four of its five datasets. We only read formats that we
  already know, so we use fixed rules for each one, but our loader cannot learn a new format.

### 2. Zhu et al. (2019)

Jieming Zhu, Shilin He, Jinyang Liu, Pinjia He, Qi Xie, Zibin Zheng, Michael R. Lyu.
"Tools and Benchmarks for Automated Log Parsing." *41st International Conference on
Software Engineering: Software Engineering in Practice (ICSE-SEIP)*, 121-130.
[arXiv:1811.03509](https://arxiv.org/abs/1811.03509)

- [ ] Read by Badrawy
- Note: The paper compares 13 parsers on 16 datasets. Drain has the best average, but no parser
  is good on all of them. It also says hand-written patterns are hard to maintain when log
  formats change, and our SSH loader has this problem.

### 3. He et al. (2021)

Shilin He, Pinjia He, Zhuangbin Chen, Tianyi Yang, Yuxin Su, Michael R. Lyu. "A Survey
on Automated Log Analysis for Reliability Engineering." *ACM Computing Surveys*, 54(6),
article 130. DOI: [10.1145/3460345](https://doi.org/10.1145/3460345)

- [ ] Read by Badrawy
- Note: The survey splits log analysis into logging, compression, parsing and mining. Our loaders
  do the parsing and our rules do the mining. It does not cover security logs, so we only use it
  for the order of the steps.
