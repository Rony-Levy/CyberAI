"""Additional synthetic stress cases. Shared traffic and threats overlap in time."""
from datetime import datetime, timedelta, timezone
from random import Random


def cohort():
    rng = Random(5012027)
    cases, truth = {}, {}
    groups = (["repeat"]*8 + ["spread"]*7 + ["compromise"]*10 + ["script"]*10
              + ["gateway"]*8 + ["retry"]*10 + ["maintenance"]*6 + ["recovery"])
    rng.shuffle(groups)
    for i, family in enumerate(groups, 1):
        key = f"S{i:02}"
        rows = []
        clock = datetime(2027, 1, 1, 2 if family == "compromise" else 12, tzinfo=timezone.utc)
        def emit(kind, user, gap=1, command="", background=False):
            nonlocal clock
            clock += timedelta(seconds=gap)
            rows.append(dict(event_id=f"e{len(rows)}", timestamp=clock.isoformat(),
                             user=user, source_ip="192.0.2.201" if background else "198.51.100.201",
                             hostname="host-"+str(rng.randrange(4)), event_type=kind,
                             process="powershell" if command else "auth", command_line=command))
        emit("successful_login", "background", background=True)
        if family in ("maintenance", "script"):
            emit("process_start", "ops", command="Get-Date" if family=="maintenance" else "-enc [inert]")
        elif family in ("spread", "gateway"):
            for j in range(rng.randint(5, 10)):
                gap = rng.randint(6, 34) if family == "spread" else rng.randint(12, 52)
                emit("failed_login", f"user{j}", gap)
        else:
            for _ in range(rng.randint(1, 2) if family=="retry" else rng.randint(3, 5)):
                emit("failed_login", "user", rng.randint(3, 60))
            if family != "repeat":
                emit("successful_login", "user", 8)
        techniques = {"repeat":["T1110"], "spread":["T1110"], "script":["T1059.001"],
                      "compromise":["T1110","T1078"]}.get(family, [])
        truth[key] = dict(family=family, malicious=bool(techniques), critical=family=="compromise",
                          techniques=techniques)
        rng.shuffle(rows)
        cases[key] = rows
    return cases, truth
