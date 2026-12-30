# Cybersecurity Threat Hunting and Attack Pattern Analysis

**Intern:** Swati Jani  
**Company:** BrainyBeam  
**Technology:** Data Science & Machine Learning  
**Libraries:** pandas, numpy, matplotlib, seaborn

A log is a diary that a computer writes. This project reads security logs and finds suspicious activity, such as someone guessing passwords.

## Data

| Source | What it has | Records |
|---|---|---|
| SSH | Login attempts | 1,000 |
| Apache | Web server messages | 310 |
| Windows | 2 practice attacks from a lab | 690 |
| **Total** | | **2,000** |

The data is public and is downloaded from GitHub:

- SSH and Apache: [Loghub](https://github.com/logpai/loghub) (Zhu et al., ISSRE 2023), free for research and academic use
- Windows: [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets), MIT licence

## Work done

| Week | File | What was done | Result |
|---|---|---|---|
| 1 | `Week1_Collect_and_Label.ipynb` | Collected and labelled the data | 28 incidents, 4 scenarios, 10 incidents kept for testing |
| 2 | `Week2_Clean_and_Normalise.ipynb` | Put all logs in one format | 2,000 records, 6 of 6 bad test records caught |
| 3 | `Week3_Count_and_Check.ipynb` | Counted events in time windows | 91 duplicates marked, no missing times |

Each week has one Excel file with its results: `Week1_Results.xlsx`, `Week2_Results.xlsx` and `Week3_Results.xlsx`.

## What we found

- 5 IPs had 10 or more failed logins. The highest had 80.
- One Windows file had the wrong time because AM/PM was missing. It was corrected.
- `WORKSTATION5` was the name of 2 different computers, so the lab number was added.
- The 1 minute window found all 4 password guessing IPs in the training data.

## Limits

- SSH and Apache labels come from our own rules, so they are not confirmed attacks.
- SSH and Apache have no timezone, so UTC is assumed. SSH also has no year, so 2000 is used as a dummy year.
- The data is a small part of the full logs (first 1,000 SSH lines and last 310 Apache lines), and the Windows attacks were done in a lab.

## How to run

```
pip install pandas numpy matplotlib seaborn openpyxl notebook
python -m notebook
```

Keep all files in one folder. Run Week 1, then Week 2, then Week 3.
