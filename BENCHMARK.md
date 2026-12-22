# ChargeFuzz Benchmark Results

Benchmark executed with budget=200 per campaign.
Note: Secure targets should have 0 findings.

| Strategy | Target | Runs | Findings | Mean steps to first bug | Mean actions covered | Mean steps |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| random | secure | 5 | 0 | n/a | 6.0 | 200.0 |
| random | vulnerable | 5 | 20 | 38.0 | 6.0 | 167.0 |
| mutation | secure | 5 | 0 | n/a | 6.0 | 200.0 |
| mutation | vulnerable | 5 | 21 | 56.0 | 6.0 | 155.8 |
| auth-binding | secure | 5 | 0 | n/a | 3.0 | 198.0 |
| auth-binding | vulnerable | 5 | 25 | 3.0 | 3.0 | 15.0 |
