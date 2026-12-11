import re
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

lines = [l.strip() for l in open("evidence/11-beacons.txt") if l.strip()]
times = pd.to_datetime(
    [re.sub(r"(\.\d{6})\d*", r"\1", l.replace(" UTC", "")) for l in lines],
    format="%b %d, %Y %H:%M:%S.%f",
)
s = pd.Series(times)
gaps = s.diff().dt.total_seconds().dropna()

fig, ax = plt.subplots(2, 1, figsize=(10, 7))
ax[0].plot(s, range(1, len(s) + 1), marker=".", linestyle="-")
ax[0].set_title("NetSupport RAT beacons to 93.152.209[.]36 (cumulative count)")
ax[0].set_ylabel("Beacons")
ax[1].plot(s[1:], gaps, marker=".", linestyle="None")
ax[1].set_ylim(0, 120)
ax[1].set_title("Time between beacons (seconds): regular interval of about 60 s")
ax[1].set_ylabel("Seconds")
ax[1].set_xlabel("Time (UTC, 10 Nov 2026)")
plt.tight_layout()
plt.savefig("screenshots/beacon-timeline.png", dpi=150)
print("Beacons:", len(s), "| median gap (s):", round(gaps.median(), 1))