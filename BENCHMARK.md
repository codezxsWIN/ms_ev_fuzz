# ChargeFuzz Benchmark Results

Benchmark executed with budget=200 per campaign.
Note: Secure targets should have 0 findings.

| Strategy | Target | Runs | Findings | Mean steps to first bug | Mean actions covered | Mean steps |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| random | secure | 5 | 0 | n/a | 6.0 | 200.0 |
| random | vulnerable | 5 | 25 | 6.6 | 5.8 | 37.4 |
| mutation | secure | 5 | 0 | n/a | 6.0 | 200.0 |
| mutation | vulnerable | 5 | 25 | 6.4 | 6.0 | 30.2 |
| auth-binding | secure | 5 | 0 | n/a | 3.0 | 199.0 |
| auth-binding | vulnerable | 5 | 25 | 3.0 | 3.0 | 15.0 |
| bandit | secure | 5 | 0 | n/a | 10.0 | 200.0 |
| bandit | vulnerable | 5 | 670 | 12.6 | 10.0 | 200.0 |

Reading this honestly: auth-binding is fastest to first bug (3.0 steps, it is a targeted test).
Bandit is slower to first bug than random/auth-binding but finds far more total findings because
UCB learns to exploit the rewarding templates and keeps going (other strategies stop at 5 findings).
All strategies: 0 findings on the secure target. Mock target only - see README for real-target results.
