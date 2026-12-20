# Lab 2B Reflection — High-Load Observability & Bottleneck Analysis

**Students:**

* Rony Levy
* Noa Cohen

**Selected Load Profile:** `burst` (2,000 events, `run_id: 55c10bec-3b49-44b0-9662-99f3e033b937`)  
**Baseline Comparison Run:** `normal` (500 events, `run_id: 06fde619-415e-4816-868f-fcd69d8228b6`)  
**Execution Environment:** macOS (Redpanda via Docker Compose + Python 3.13 virtual environment; `pytest` passed 14/14 unit tests prior to load runs)

---

## 1. Initial Dashboard Impression vs. CSV Time-Series Reality & Remaining Uncertainty

**What the dashboard suggested:** At first glance, the dashboard suggested that the Orchestrator was under the most pressure: its utilization was `97.0%`, even though both queues were empty (`0/500`) by the time we captured the screenshot.

**What the CSV confirmed:** The CSV confirmed the Orchestrator as the bottleneck. By 0.5 s, the Detector had emitted 50 alerts and the Orchestrator had processed only 2.

**What the CSV contradicted:** The end-of-run dashboard (`0/500` alert backlog) hid how large the backlog had been. The CSV showed that it peaked at **1,216 queued alerts** at t = 21.32 s, with one more alert being processed (1,217 in flight). The backlog reached zero 58.55 s after the run began, about 37 s after the Detector finished. A screenshot taken after drainage would have suggested a healthy queue; only the time series revealed the overload.

**Remaining uncertainty:** The measurements identify the slow stage (`28.29 ms` mean Orchestrator processing time vs. `7.98 ms` in the Detector), but they do not establish how much of its processing time came from computation (XAI/RAI/Meta-AI scoring), synchronous disk logging (`audit.jsonl`), or Kafka broker I/O.

---

## 2. Key Technical Takeaways from the Experiment

1. **Bottlenecks Emerge at the Slowest Serial Stage, Not at Ingestion:**

   Before running the `burst` stress test, we expected the initial ingress spike (`1,282.56 events/s` peak sample; `254.03 events/s` sample mean; `103.3 events/s` active-period rate = 2,000 events / 19.4 s) to overwhelm the ML Detector first. However, the CSV telemetry showed that the Detector sustained `96.96 events/s` mean sample throughput (`94.4 events/s` active-period rate; `75.2%` estimated active-window utilization; `81.6%` dashboard reading) and cleared its ingress queue in `~21.3 s`. The true bottleneck occurred downstream in the single-threaded **Agent Orchestrator**, which operated at `97.0%` utilization with a mean throughput of `34.70 alerts/s` (`34.4 alerts/s` active-period rate; samples up to `38.47 alerts/s`).
2. **Latency Under Load Is Dominated by Queueing Delay, Not Active Service Time:**

   Comparing `normal` and `burst` CSV logs demonstrated that active Orchestrator service time did not degrade (`30.91 ms` mean in `normal` vs. `28.29 ms` mean in `burst`). Instead, full-pipeline E2E latency jumped from `158.97 ms` mean to `18,850.21 ms` mean (`36,144.8 ms` trailing dashboard reading; `39,074.9 ms` for the final alert). Queue waiting time in `morpheus.alerts` (`17,892.31 ms` mean) accounted for **94.92% (approximately 95%)** of total E2E latency.
3. **Zero Data Loss via Decoupled Broker Buffering:**

   The CSV confirmed that all 2,000 events were processed and that both queues were empty at the end of the burst run.

---

## 3. Environment & Operational Notes

* **macOS Loopback Configuration:** On macOS, `localhost:9092` resolved to IPv6 (`::1`) while Redpanda advertised IPv4 (`127.0.0.1`), causing initial `KafkaTimeoutError` exceptions. Setting `bootstrap_servers: 127.0.0.1:9092` in `config/settings.yaml` resolved connectivity across all components.
* **Clean Experimental Isolation:** Deleting `data/high_load_metrics.jsonl` between the `normal` and `burst` runs while preserving `fingerprint_profiles.json` and waiting for full queue drainage ensured uncontaminated comparison metrics.

---

## 4. Prioritized Improvement & Security Trade-Off

In a production SOC, a ~35-second alert queueing delay creates a blind spot during rapid multi-stage intrusions. Our single prioritized improvement is **horizontal scaling of the Agent Orchestrator** by partitioning `morpheus.alerts` (e.g., 4 partitions) and running 4 parallel Orchestrator workers in a consumer group (an estimated capacity increase to ~135–140 alerts/s, subject to empirical testing). **Security Trade-Off:** Parallel workers across partitions can process correlated alerts from the same attack sequence out of order if routed to different partitions, weakening cross-event correlation. Partitioning by entity key (`user_id` or `host`) preserves per-entity ordering while unlocking parallel throughput.