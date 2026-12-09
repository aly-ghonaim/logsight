"""Streamlit dashboard. Owner: Member 4.

Run with: streamlit run logsight/dashboard/app.py
Reads the SQLite file produced by the CLI; never reads ground truth.
Shows event volume, alert totals, severity, searchable alerts, and the
original records behind a selected alert. Wording: alerts are
"indicators requiring analyst review".
"""
