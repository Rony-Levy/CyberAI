"""Fit L2-regularized logistic regression on independent synthetic aggregates."""
import json
import math
import random

from m4 import FEATURES, MODEL


def training_rows():
    rng = random.Random(412)
    for _ in range(800):
        profile = rng.choice(["office", "typo", "burst", "spread", "takeover"])
        if profile == "office":
            n = rng.randint(0, 5)
            accounts = rng.randint(1, n) if n else 0
            counts = [1] * accounts
            for _ in range(n - accounts):
                counts[rng.randrange(accounts)] += 1
            peak = max(counts, default=0)
            depth = 0
        elif profile == "spread":
            accounts = rng.randint(5, 10)
            peak = rng.randint(1, 2)
            n, depth = accounts * peak, 0
        else:
            accounts = 1
            peak = n = rng.randint(1, 2) if profile == "typo" else rng.randint(2, 9)
            depth = n if profile != "burst" else 0
        night = depth if rng.random() < (0.65 if profile == "takeover" else 0.1) else 0
        yield [1, peak, min(n, 12), accounts, depth, night], int(profile not in ("office", "typo"))


def train():
    rows = list(training_rows())
    w = [0.] * (1 + len(FEATURES))
    for _ in range(1200):
        grad = [0.] + [0.005 * v for v in w[1:]]
        for x, y in rows:
            error = 1 / (1 + math.exp(-sum(a*b for a, b in zip(w, x)))) - y
            for j, value in enumerate(x):
                grad[j] += error * value / len(rows)
        w = [v - 0.12 * g for v, g in zip(w, grad)]
    return dict(features=list(FEATURES), intercept=w[0], weights=dict(zip(FEATURES, w[1:])),
                threshold=0.75, algorithm="L2 logistic regression", seed=412, rows=len(rows))


if __name__ == "__main__":
    MODEL.write_text(json.dumps(train(), indent=2) + "\n")
    print(MODEL.read_text())
