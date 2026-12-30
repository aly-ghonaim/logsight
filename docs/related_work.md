# Related work

Three peer-reviewed sources per member. Open and read a paper before citing it,
then replace the draft note with two sentences in your own words.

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

The draft notes below were written with Claude from abstracts and publisher pages.
They are not yet in Badrawy's words.

### 1. He, Zhu, Zheng and Lyu (2017): Drain

- [ ] Read by Badrawy
- **Reference:** P. He, J. Zhu, Z. Zheng and M. R. Lyu, "Drain: An Online Log Parsing Approach
  with Fixed Depth Tree," in *Proc. IEEE International Conference on Web Services (ICWS)*,
  2017, pp. 33-40. DOI: 10.1109/ICWS.2017.13
- Draft note: Drain turns raw log lines into templates as they arrive, using a tree of fixed depth
  so it does not need offline training. It was tested on five real log datasets and was the most
  accurate on four of them.
- **Link to LogSight:** Drain learns formats automatically; we wrote one fixed pattern per source,
  which is simpler and exact for our two formats but cannot handle new message types (our
  limitation in section 6 of the pipeline chapter).

### 2. Zhu et al. (2019): Tools and benchmarks for automated log parsing

- [ ] Read by Badrawy
- **Reference:** J. Zhu, S. He, J. Liu, P. He, Q. Xie, Z. Zheng and M. R. Lyu, "Tools and
  Benchmarks for Automated Log Parsing," in *Proc. 41st International Conference on Software
  Engineering: Software Engineering in Practice (ICSE-SEIP)*, 2019, pp. 121-130.
  arXiv: 1811.03509
- Draft note: The authors compare 13 log parsers on 16 log datasets for accuracy, robustness and
  speed, and release the tools and data so others can repeat the tests. They argue that parsing
  logs into structured events is the first step of any log analysis.
- **Link to LogSight:** Supports our design of turning every line into one structured `Event`
  before detection, and our focus on releasing code, seeds and tests so results can be repeated.

### 3. He et al. (2021): Survey on automated log analysis

- [ ] Read by Badrawy
- **Reference:** S. He, P. He, Z. Chen, T. Yang, Y. Su and M. R. Lyu, "A Survey on Automated Log
  Analysis for Reliability Engineering," *ACM Computing Surveys*, vol. 54, no. 6, article 130,
  2021. DOI: 10.1145/3460345
- Draft note: A survey of the whole log-analysis process: writing logs, compressing them, parsing
  them into templates, and using them for anomaly detection, failure prediction and diagnosis.
  It also lists open-source tools and public datasets.
- **Link to LogSight:** Places our loader and storage in the "parsing" stage of the standard log
  analysis pipeline, and our rules in the "anomaly detection" stage.
