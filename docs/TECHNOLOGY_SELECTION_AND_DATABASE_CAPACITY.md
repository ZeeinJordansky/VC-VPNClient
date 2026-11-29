# Reliability-First Architecture and Technology Selection

This standard governs architectural choices, infrastructure, databases, queues, caches, storage, frameworks, and external services. Read it before choosing or replacing a core technology.

## 1. Primary decision rule: reliability first

Do not choose a technology merely because it is easiest to code, most familiar, trendy, or produces the smallest initial diff.

**Choose first for correctness, reliability, security, durability, recoverability, demonstrated workload fit, and operational maturity.** Consider implementation simplicity, developer convenience, and short-term cost only after the candidate meets the required reliability and capacity criteria.

A slightly more complex technology is the correct choice when evidence shows it materially improves the product's reliability, consistency, recovery, security, or ability to handle the required workload. Complexity is a cost to manage, not an absolute reason to reject a better engineering choice.

Do not invert this into "always choose the biggest or most complex platform." A complicated distributed system with weak operations can be less reliable than a mature single-service architecture. Compare evidence, failure modes, and operational ownership.

## 2. Establish workload and service requirements before choosing

Do not select a database or infrastructure component by its popularity or by generic claims such as "it scales to millions."

Build a workload profile from actual requirements and observed data. Where exact production measurements are unavailable, state assumptions and derive a testable estimate with the user/project owner.

Record, where applicable:
- expected active users, concurrent users, request rate and peak burst rate;
- read/write ratio and transaction mix;
- average, p95 and maximum payload size;
- data volume now, expected growth, retention and deletion needs;
- query patterns, filtering, sorting, joins, aggregations and pagination;
- hot-key distribution, tenant skew and write contention;
- consistency requirements and acceptable staleness;
- latency SLOs for p50/p95/p99;
- availability objective and acceptable downtime;
- RPO (maximum acceptable data loss) and RTO (recovery time);
- geographic distribution and data residency constraints;
- security, access isolation, audit and encryption requirements;
- budget, staffing, operational skill and support model.

Distinguish average load from peak and sustained load. A short burst, a sustained high-throughput workload, a large analytical query and a write-heavy transactional workload stress systems differently.

Do not invent target values. If the user has not supplied them, propose a conservative, explicit workload model and identify the values that require confirmation.

## 3. Create an evidence-based candidate comparison

For every core technology choice, compare credible candidates against the same workload and operational constraints.

Use a decision table such as:

| Criterion | Questions |
|---|---|
| Correctness and data model | Does the technology naturally enforce required invariants and relationships? |
| Durability | What acknowledgement means data is durable? What can be lost on crash? |
| Consistency and transactions | What isolation and consistency guarantees exist for the required operations? |
| Availability | What fails when a node, zone, region, or network path fails? |
| Recovery | How are backups restored, replicas promoted, and corrupted data recovered? |
| Measured performance | What throughput and p50/p95/p99 latency are achieved by the actual workload? |
| Capacity and headroom | Can it sustain expected peaks plus agreed growth reserve without saturation? |
| Security | Are authentication, authorization, encryption, auditing and isolation adequate? |
| Operations | How are upgrades, monitoring, patching, failover and incident response performed? |
| Ecosystem maturity | Are drivers, tooling, documentation and support mature for the chosen language/runtime? |
| Compatibility | Can existing data, applications, tools and deployment processes migrate safely? |
| Cost and staffing | What are infrastructure, backup, network, license and human operating costs? |
| Portability | What is the vendor lock-in and exit/migration cost? |

Do not fabricate a universal score. Weight criteria according to the product's actual risk. For systems storing money, identity, ownership or critical user data, durability, consistency, access control and recovery normally outweigh small differences in developer convenience.

Document:
- candidates considered;
- requirements and assumptions;
- evidence and benchmark environment;
- risks and limitations;
- chosen option and why alternatives were rejected;
- migration and rollback strategy;
- what new evidence would cause the choice to be revisited.

For a low-risk, local change, a short rationale is enough. For selecting or replacing a core database, runtime, storage engine, queue or hosting platform, create a proper Architecture Decision Record (ADR) or equivalent project documentation.

## 4. Database selection: match the workload, not the trend

Never say that PostgreSQL, MySQL, MongoDB, Redis, SQLite, or any other database "handles X million users" as a universal fact. Capacity depends on version, schema, indexes, query plans, hardware, storage, network, configuration, replication, connection management, dataset shape and workload.

Evaluate the real data model and semantics:
- relational joins, constraints, transactions and referential integrity;
- document ownership and nested data access;
- key-value lookup and expiration;
- time-series/event ingestion;
- analytical scans and aggregations;
- full-text or vector search when explicitly needed;
- multi-tenant isolation;
- concurrent updates and hot records.

Use a relational database when relational integrity, transactional workflows, constraints and joins are central. Consider document/key-value/time-series/analytical systems only when their data model and access pattern provide a concrete advantage that justifies their operational cost. A cache is not a durable source of truth unless the system explicitly provides and verifies the required durability semantics.

For each candidate database, verify the exact engine/version and deployment topology. Check official documentation for:
- transaction and isolation semantics;
- replication and failover guarantees;
- durability and write acknowledgement;
- connection limits and pooling;
- backup and point-in-time recovery;
- online schema changes and upgrade compatibility;
- storage and index behavior;
- known limits and operational guidance.

Do not make a technology decision from a benchmark blog alone.

## 5. Database capacity testing and benchmarking

When selecting a database or claiming capacity, test it under a representative workload in an isolated environment. Do not run stress tests against production without explicit authorization.

### 5.1 Build representative test data

Use synthetic data with realistic shape and distribution:
- representative row/document counts and data sizes;
- realistic cardinality, null rates, duplicates and hot keys;
- actual query parameters and selectivity;
- realistic indexes and constraints;
- realistic read/write mix;
- realistic transaction sizes and concurrency.

A benchmark with a tiny dataset that fits entirely in cache does not prove capacity for a much larger production database. Document where test data differs from expected production data.

### 5.2 Test load profiles

Run distinct profiles rather than one headline benchmark:
1. **Baseline:** normal expected traffic.
2. **Peak:** expected busy-period concurrency and request mix.
3. **Burst:** sudden traffic spike and recovery after the spike.
4. **Sustained/soak:** long enough to reveal memory growth, connection leaks, bloat, queue buildup, checkpoint/compaction effects and latency drift.
5. **Headroom:** higher-than-expected load, based on an agreed growth reserve (for example, multiples of forecast peak rather than a universal magic number).
6. **Degraded mode:** replica lag, slow storage, network interruption, unavailable dependency and constrained resources where safely reproducible.

Do not extrapolate linearly from one low-load measurement. Capacity cliffs, lock contention and cache misses can make performance nonlinear.

### 5.3 Record metrics

Record at minimum, where available:
- operations/transactions per second and completed requests per second;
- p50, p95 and p99 latency;
- error, timeout, deadlock and retry rates;
- active/idle/waiting connections and pool saturation;
- CPU, RAM, disk IOPS/throughput, storage latency and network usage;
- cache hit/miss and buffer pressure;
- lock waits, slow queries and query plans;
- replication lag and failover duration;
- queue depth and background-worker lag;
- storage growth and backup/restore duration.

State the hardware/instance shape, storage type, database version, configuration, dataset size, benchmark tool, query mix, run duration, concurrency and warm/cold cache conditions. Publish measurements only with this context.

### 5.4 Define acceptance criteria before the test

Set product-specific limits for:
- maximum p95/p99 latency at target peak;
- minimum sustained throughput;
- acceptable error and timeout rates;
- CPU/RAM/storage saturation thresholds;
- connection headroom;
- replication lag;
- RPO/RTO and failover;
- recovery after burst or failure.

There is no universally correct latency or connection threshold. Derive SLOs from user experience and business requirements, then reserve sufficient capacity for growth and failover. A database that barely handles the forecast peak at 100% saturation is not production-ready.

### 5.5 Test recovery, not just speed

For important data stores, verify:
- backup integrity and an actual restore in a safe environment;
- point-in-time recovery if required;
- primary restart/crash behavior;
- replica promotion/failover where configured;
- network interruption and reconnection;
- connection pool recovery;
- schema migration and rollback/forward-fix;
- application behavior during database unavailability.

A fast database that cannot meet data-loss and recovery objectives is not the reliable choice for critical data.

## 6. Reliability architecture beyond the database

For each core component identify failure modes and recovery:
- compute/node/process crash;
- availability-zone or region outage;
- network partition, DNS or certificate failure;
- storage exhaustion or corruption;
- credentials expiry or rotation;
- overload and dependency throttling;
- bad deployment or schema migration;
- operator error and accidental deletion;
- backup corruption or restore failure.

Determine whether the system should fail closed, degrade gracefully, queue work, or reject requests. Preserve consistency for critical writes. Do not pretend asynchronous replication is zero data loss unless the actual configuration and acknowledgement semantics prove it.

Evaluate redundancy, replicas, multi-zone/region, queues and caches based on required availability and recovery objectives. Redundancy without monitoring, tested failover and documented ownership can create false confidence.

## 7. Technology lifecycle and operational maturity

Before adopting a core technology, verify:
- supported versions and security update cadence;
- upgrade and migration process;
- official documentation and ecosystem health;
- client/driver stability for the chosen language;
- observability and backup tooling;
- support and incident response options;
- compatibility with hosting and deployment;
- licensing and long-term maintenance;
- exit strategy and data portability.

A technology that looks fast in a demo but is difficult to patch, monitor, back up or staff can be a reliability risk.

## 8. Make reliability trade-offs explicit

When two candidates differ, state:
- which failure mode each handles better;
- what data might be lost and under what acknowledgement/recovery scenario;
- how the system behaves during overload;
- what the operator must do during an incident;
- what costs and complexity are introduced;
- which measurements support the decision.

Do not hide a reliability trade-off inside a vague statement like "more scalable." Name the metric, guarantee, topology or failure mode.

## 9. No speculative claims

Never invent benchmark numbers, maximum users, TPS, availability percentages, latency, RPO, RTO or failover times. Never reuse a vendor marketing maximum as the capacity of the user's setup.

If the database cannot be run or benchmarked in the current environment:
- compare documented guarantees and operational model;
- describe the proposed test plan and workload assumptions;
- state that actual capacity is unverified;
- do not claim it supports a specific production scale.

## 10. Decision principle

**Choose the most reliable technology that meets the real requirements and can be operated responsibly.** A simple solution is preferred only when it offers equivalent correctness, security, durability, recovery and measured capacity. Do not sacrifice reliability merely to reduce implementation effort or initial complexity.
