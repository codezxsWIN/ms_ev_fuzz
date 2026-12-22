# ChargeFuzz Benchmark Results

Equal budget=200 steps per campaign, 10 seeds per cell. Values are mean ± sample stdev across seeds.
Note: Secure targets should have 0 findings. This table supersedes the v2 numbers (5 seeds, no qlearning, no stdev).

| Strategy | Target | Runs | Findings/run (total) | Steps to first bug (runs w/ bug) | Coverage: actions | Coverage: transitions | Mean steps |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| random | secure | 10 | 0.0 ± 0.0 (0) | n/a | 6.0 ± 0.0 | n/a | 200.0 |
| random | vulnerable | 10 | 5.0 ± 0.0 (50) | 10.1 ± 11.7 (10/10) | 5.9 ± 0.3 | n/a | 38.1 |
| mutation | secure | 10 | 0.0 ± 0.0 (0) | n/a | 6.0 ± 0.0 | n/a | 200.0 |
| mutation | vulnerable | 10 | 5.0 ± 0.0 (50) | 9.5 ± 9.9 (10/10) | 6.0 ± 0.0 | n/a | 38.2 |
| auth-binding | secure | 10 | 0.0 ± 0.0 (0) | n/a | 3.0 ± 0.0 | n/a | 199.0 |
| auth-binding | vulnerable | 10 | 5.0 ± 0.0 (50) | 3.0 ± 0.0 (10/10) | 3.0 ± 0.0 | n/a | 15.0 |
| bandit | secure | 10 | 0.0 ± 0.0 (0) | n/a | 10.0 ± 0.0 | n/a | 200.0 |
| bandit | vulnerable | 10 | 133.9 ± 1.2 (1339) | 14.7 ± 5.0 (10/10) | 10.0 ± 0.0 | n/a | 200.0 |
| qlearning | secure | 10 | 0.0 ± 0.0 (0) | n/a | 12.0 ± 0.0 | 41.1 ± 5.6 | 200.0 |
| qlearning | vulnerable | 10 | 104.0 ± 9.6 (1040) | 5.3 ± 4.5 (10/10) | 12.0 ± 0.0 | 34.4 ± 4.6 | 200.0 |

Reading this honestly:
- Fastest to first bug: auth-binding (3.0 steps mean). auth-binding is a targeted 3-step test, not a search, so beating it on this metric is not expected of any explorer.
- Q-learning finds fewer findings/run than the UCB bandit (104.0 vs 133.9) and reaches first bug in 5.3 vs 14.7 steps. Both farm repeat occurrences of already-known violations once learned; a high findings count is exploitation, not distinct bugs.
- Q-learning transition coverage is lower on the vulnerable target (34.4) than the secure one (41.1): once a violation is found, exploitation narrows exploration.
- Findings are not perfectly comparable across strategies: random/mutation/auth-binding stop after 5 findings, bandit and qlearning run the full budget; qlearning additionally counts invalid-tag authorize/start acceptance as findings, which the other strategies do not check for.
- Coverage: 'actions' is distinct templates tried (comparable across strategies, different template sets); 'transitions' is distinct (state, action, response-class) triples and is only instrumented for qlearning.
- Secure target: 0 findings for every strategy. Mock target only - see README/REAL_TARGET.md for real-target results.
