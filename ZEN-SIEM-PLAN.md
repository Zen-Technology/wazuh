# Zen SIEM - Complete Build Plan

## From Wazuh Code Review to Custom SIEM Platform

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Wazuh Architecture Review](#2-wazuh-architecture-review)
3. [Zen SIEM Architecture](#3-zen-siem-architecture)
4. [Technology Stack](#4-technology-stack)
5. [Phase 1: Core Engine](#5-phase-1-core-engine)
6. [Phase 2: Agent System](#6-phase-2-agent-system)
7. [Phase 3: Detection Engine](#7-phase-3-detection-engine)
8. [Phase 4: API Layer](#8-phase-4-api-layer)
9. [Phase 5: Web Dashboard](#9-phase-5-web-dashboard)
10. [Phase 6: Integrations](#10-phase-6-integrations)
11. [Phase 7: Advanced Features](#11-phase-7-advanced-features)
12. [Phase 8: Deployment & Operations](#12-phase-8-deployment--operations)
13. [Repository Structure](#13-repository-structure)
14. [Database Schema](#14-database-schema)
15. [API Specification](#15-api-specification)
16. [Security Considerations](#16-security-considerations)
17. [Testing Strategy](#17-testing-strategy)
18. [Development Roadmap](#18-development-roadmap)

---

## 1. Executive Summary

**Zen SIEM** is a modern, from-scratch Security Information and Event Management platform inspired by Wazuh's open-source architecture. After a comprehensive review of Wazuh's 500K+ lines of C/C++/Python code, this plan distills the essential SIEM capabilities into a modern, maintainable architecture using contemporary tooling.

### What Wazuh Does (and What We're Building)

| Wazuh Capability | Zen SIEM Equivalent | Priority |
|---|---|---|
| Agent-based endpoint monitoring | Zen Agent (Rust) | P0 |
| Log collection & analysis | Zen Collector + Zen Engine | P0 |
| Rule-based threat detection | Zen Detection Engine | P0 |
| File integrity monitoring (FIM) | Zen FIM Module | P0 |
| Vulnerability detection | Zen Vuln Scanner | P1 |
| Configuration assessment (SCA) | Zen Compliance Module | P1 |
| Active response | Zen Response Module | P1 |
| REST API | Zen API (FastAPI) | P0 |
| Web dashboard | Zen Dashboard (Next.js) | P0 |
| Cluster/HA | Zen Cluster | P2 |
| Cloud security (AWS/Azure/GCP) | Zen Cloud Module | P2 |

### Key Differences from Wazuh

1. **Modern language choices**: Rust (agent/engine) + Python (API) + TypeScript (dashboard) vs. Wazuh's C/C++ legacy
2. **Modern web stack**: Next.js dashboard with real-time WebSocket updates vs. Wazuh's separate dashboard-plugins repo
3. **Unified codebase**: Monorepo with all components vs. Wazuh's multi-repo spread
4. **Cloud-native**: Kubernetes-first deployment vs. Wazuh's traditional install
5. **YAML-first config**: Human-readable YAML vs. Wazuh's XML-based ossec.conf
6. **Built-in SOAR**: Automated response playbooks from day one

---

## 2. Wazuh Architecture Review

### How Wazuh Works (Lessons Learned)

After reviewing the full Wazuh codebase, here are the key architectural patterns:

#### 2.1 Multi-Process Daemon Architecture
Wazuh runs as multiple cooperating daemons:
- **wazuh-agentd** (`src/client-agent/`) - Agent process on endpoints
- **wazuh-remoted** (`src/remoted/`) - Receives agent data on manager
- **wazuh-analysisd** (`src/analysisd/`) - Rule/decoder engine
- **wazuh-monitord** (`src/monitord/`) - Monitoring daemon
- **wazuh-logcollector** (`src/logcollector/`) - Log collection
- **wazuh-execd** (`src/os_execd/`) - Active response execution
- **wazuh-db** (`src/wazuh_db/`) - SQLite database manager
- **wazuh-authd** (`src/os_auth/`) - Agent authentication

**Zen Lesson**: We consolidate into fewer, more capable processes using async runtimes.

#### 2.2 Communication Model
- Agents connect to manager on TCP port **1514** (encrypted)
- Agent enrollment via port **1515** (TLS)
- Inter-process communication via **Unix domain sockets**
- API communication via **Unix sockets** (engine.socket, api.socket)
- Message format: Custom binary protocol + JSON payloads

**Zen Lesson**: Use gRPC for agent-server communication, WebSockets for real-time dashboard.

#### 2.3 Detection Engine (Analysis)
Wazuh's v5 Engine architecture (from `src/engine/`):
- **Builder** compiles rules/decoders into executable policies
- **Orchestrator** routes events to appropriate policies
- **Backend** executes compiled policy code
- **KVDB** (RocksDB) for fast key-value lookups
- Rules are XML-based with levels 0-16

**Zen Lesson**: Use a similar pipeline but with YAML rules and a Rust-based engine.

#### 2.4 Data Collection Modules
Wazuh modules (`src/wazuh_modules/`):
- **Syscollector**: Hardware, OS, network, packages, ports, processes
- **SCA**: Security Configuration Assessment (CIS benchmarks)
- **Vulnerability Scanner**: CVE correlation against installed packages
- **Cloud modules**: AWS (CloudTrail, GuardDuty), Azure, GCP
- **FIM** (`src/syscheckd/`): File hash monitoring, real-time via inotify

**Zen Lesson**: Modular plugin architecture where each collector is independent.

#### 2.5 API & Framework
- Python-based REST API (`api/`)
- Python framework for business logic (`framework/`)
- JWT authentication with RBAC
- OpenAPI/Swagger specification

**Zen Lesson**: FastAPI provides better async performance, auto-docs, and type safety.

#### 2.6 Storage Architecture
- **SQLite** for agent data, FIM data, vulnerability data
- **RocksDB** for engine key-value store
- **File system** for rules, decoders, policies
- **Elasticsearch/OpenSearch** for alert indexing (separate repo)

**Zen Lesson**: Use PostgreSQL + TimescaleDB for time-series events, Redis for cache.

---

## 3. Zen SIEM Architecture

### 3.1 High-Level Architecture

```
                         +------------------+
                         |   Zen Dashboard  |
                         |   (Next.js App)  |
                         +--------+---------+
                                  |
                           HTTPS / WebSocket
                                  |
                         +--------+---------+
                         |    Zen API       |
                         |   (FastAPI)      |
                         +--------+---------+
                                  |
                    +-------------+-------------+
                    |                           |
           +--------+--------+       +---------+---------+
           | Zen Engine      |       | Zen Message Bus   |
           | (Rust Binary)   |       | (Redis/NATS)      |
           +--------+--------+       +---------+---------+
                    |                           |
        +-----------+-----------+    +----------+----------+
        |           |           |    |                     |
   +----+----+ +----+----+ +---+---+|  +------------------+
   |Detection| |  Event  | | Alert ||  |  Response Engine  |
   | Engine  | |Pipeline | |Manager||  |  (Playbooks)      |
   +---------+ +---------+ +------+|  +------------------+
                                    |
              +---------------------+---------------------+
              |                     |                     |
     +--------+--------+  +--------+--------+  +---------+---------+
     | PostgreSQL       |  | TimescaleDB     |  | Redis             |
     | (Config/Users)   |  | (Events/Alerts) |  | (Cache/PubSub)    |
     +------------------+  +-----------------+  +-------------------+

     ============= Network Boundary =============

     +----------+    +----------+    +----------+
     |Zen Agent |    |Zen Agent |    |Zen Agent |
     | (Rust)   |    | (Rust)   |    | (Rust)   |
     +----------+    +----------+    +----------+
      Endpoint 1      Endpoint 2      Endpoint 3
```

### 3.2 Data Flow

```
1. Agent collects data (logs, FIM, inventory, etc.)
         |
2. Agent sends via gRPC (TLS-encrypted) to Zen Server
         |
3. Server receives via Collector Service
         |
4. Event enters Processing Pipeline:
   a. Parsing (normalize raw data)
   b. Enrichment (GeoIP, threat intel, asset context)
   c. Detection (rule matching, correlation)
   d. Alerting (generate alerts for matches)
         |
5. Alerts stored in TimescaleDB + forwarded to:
   a. Dashboard (WebSocket push)
   b. Response Engine (automated playbooks)
   c. External integrations (email, Slack, PagerDuty)
```

---

## 4. Technology Stack

### 4.1 Core Components

| Component | Technology | Rationale |
|---|---|---|
| **Agent** | Rust | Memory safety, performance, small binary size |
| **Engine** | Rust | High-throughput event processing |
| **API** | Python + FastAPI | Rapid development, async, auto-docs |
| **Dashboard** | Next.js 14 + TypeScript | SSR, React ecosystem, real-time |
| **Primary DB** | PostgreSQL 16 | Reliable, JSONB support, extensions |
| **Time-Series DB** | TimescaleDB | Built on PostgreSQL, optimized for events |
| **Cache/PubSub** | Redis 7 | Real-time messaging, session cache |
| **Message Queue** | NATS | Lightweight, cloud-native messaging |
| **Search** | OpenSearch | Full-text search on events (optional) |
| **Container** | Docker + K8s | Cloud-native deployment |

### 4.2 Agent Modules

| Module | Purpose | Wazuh Equivalent |
|---|---|---|
| `zen-log-collector` | Collect and forward logs | `logcollector` |
| `zen-fim` | File integrity monitoring | `syscheckd` |
| `zen-inventory` | System inventory (HW, SW, network) | `syscollector` |
| `zen-sca` | Security configuration assessment | `wm_sca` |
| `zen-rootcheck` | Rootkit detection | `rootcheck` |
| `zen-command` | Execute commands and return output | `os_execd` |
| `zen-docker` | Container monitoring | `wm_docker` |

### 4.3 Dashboard Stack

| Layer | Technology |
|---|---|
| Framework | Next.js 14 (App Router) |
| UI Components | shadcn/ui + Tailwind CSS |
| Charts | Recharts or Tremor |
| State Management | Zustand |
| Real-time | Socket.io or native WebSocket |
| Tables | TanStack Table |
| Auth | NextAuth.js |

---

## 5. Phase 1: Core Engine

### 5.1 Event Processing Pipeline (Rust)

The heart of Zen SIEM. Inspired by Wazuh's `src/engine/` v5 architecture.

#### Directory: `zen-engine/`

```
zen-engine/
├── Cargo.toml
├── src/
│   ├── main.rs                 # Engine entry point
│   ├── server/
│   │   ├── mod.rs
│   │   ├── grpc_server.rs      # gRPC server for agent connections
│   │   └── api_server.rs       # Internal API for management
│   ├── pipeline/
│   │   ├── mod.rs
│   │   ├── parser.rs           # Log parsing (syslog, JSON, CEF, etc.)
│   │   ├── normalizer.rs       # Normalize to common schema (ECS)
│   │   ├── enricher.rs         # GeoIP, threat intel enrichment
│   │   └── output.rs           # Route processed events
│   ├── detection/
│   │   ├── mod.rs
│   │   ├── rule_engine.rs      # Rule matching engine
│   │   ├── rule_loader.rs      # Load YAML rules
│   │   ├── correlation.rs      # Multi-event correlation
│   │   └── sigma.rs            # Sigma rule support
│   ├── storage/
│   │   ├── mod.rs
│   │   ├── postgres.rs         # PostgreSQL client
│   │   ├── timescale.rs        # TimescaleDB events
│   │   └── redis.rs            # Redis cache/pubsub
│   ├── config/
│   │   ├── mod.rs
│   │   └── settings.rs         # Engine configuration
│   └── metrics/
│       ├── mod.rs
│       └── prometheus.rs       # Metrics export
```

#### Key Implementation: Event Processing

```rust
// zen-engine/src/pipeline/mod.rs (conceptual)

pub struct EventPipeline {
    parser: Box<dyn Parser>,
    normalizer: Normalizer,
    enrichers: Vec<Box<dyn Enricher>>,
    detector: DetectionEngine,
    outputs: Vec<Box<dyn Output>>,
}

impl EventPipeline {
    pub async fn process(&self, raw_event: RawEvent) -> Result<ProcessedEvent> {
        // 1. Parse raw log into structured event
        let parsed = self.parser.parse(&raw_event)?;

        // 2. Normalize to Elastic Common Schema (ECS)
        let normalized = self.normalizer.normalize(parsed)?;

        // 3. Enrich with context (GeoIP, threat intel, asset info)
        let mut enriched = normalized;
        for enricher in &self.enrichers {
            enriched = enricher.enrich(enriched).await?;
        }

        // 4. Run through detection engine
        let alerts = self.detector.evaluate(&enriched)?;

        // 5. Send to outputs
        for output in &self.outputs {
            output.send(&enriched, &alerts).await?;
        }

        Ok(enriched)
    }
}
```

### 5.2 Configuration Schema

Replace Wazuh's XML (`ossec.conf`) with YAML:

```yaml
# zen-server.yml
server:
  name: "zen-siem-manager"
  bind_address: "0.0.0.0"
  grpc_port: 5514          # Agent connections (Wazuh: 1514)
  api_port: 5515            # Management API (Wazuh: 55000)
  enrollment_port: 5516     # Agent enrollment (Wazuh: 1515)

  tls:
    cert: "/etc/zen-siem/certs/server.crt"
    key: "/etc/zen-siem/certs/server.key"
    ca: "/etc/zen-siem/certs/ca.crt"

database:
  postgres:
    host: "localhost"
    port: 5432
    name: "zen_siem"
    user: "zen_siem"
    password_env: "ZEN_DB_PASSWORD"

  redis:
    host: "localhost"
    port: 6379

engine:
  workers: 4                # Processing threads
  max_eps: 10000            # Max events per second
  queue_size: 100000        # Event queue buffer

detection:
  rules_dir: "/etc/zen-siem/rules/"
  sigma_dir: "/etc/zen-siem/sigma/"
  custom_rules_dir: "/etc/zen-siem/custom-rules/"
  correlation:
    enabled: true
    window: 300             # seconds

logging:
  level: "info"
  format: "json"
  output: "/var/log/zen-siem/engine.log"

enrichment:
  geoip:
    enabled: true
    database: "/etc/zen-siem/geoip/GeoLite2-City.mmdb"
  threat_intel:
    enabled: true
    feeds:
      - name: "abuse-ipdb"
        type: "ip"
        url: "https://api.abuseipdb.com/api/v2/blacklist"
        refresh_interval: 3600
```

### 5.3 Tasks

- [ ] Set up Rust workspace with Cargo
- [ ] Implement gRPC server with TLS (using `tonic`)
- [ ] Build event pipeline (parse -> normalize -> enrich -> detect -> output)
- [ ] Implement log parsers: syslog (RFC 3164/5424), JSON, CEF, LEEF, Windows Event Log
- [ ] Implement ECS (Elastic Common Schema) normalizer
- [ ] Build GeoIP enricher using MaxMind (like Wazuh's `src/engine/source/geo/`)
- [ ] Implement PostgreSQL/TimescaleDB storage backend
- [ ] Implement Redis pub/sub for real-time event streaming
- [ ] Add Prometheus metrics endpoint
- [ ] Write configuration loader (YAML via `serde`)

---

## 6. Phase 2: Agent System

### 6.1 Agent Architecture (Rust)

Inspired by Wazuh's agent (`src/client-agent/`) but modernized.

#### Directory: `zen-agent/`

```
zen-agent/
├── Cargo.toml
├── src/
│   ├── main.rs                 # Agent entry point
│   ├── agent/
│   │   ├── mod.rs
│   │   ├── config.rs           # Agent configuration
│   │   ├── enrollment.rs       # Server registration
│   │   ├── connection.rs       # gRPC connection to server
│   │   └── heartbeat.rs        # Keep-alive mechanism
│   ├── modules/
│   │   ├── mod.rs
│   │   ├── log_collector.rs    # Log file collection
│   │   ├── fim.rs              # File integrity monitoring
│   │   ├── inventory.rs        # System inventory
│   │   ├── sca.rs              # Security config assessment
│   │   ├── rootcheck.rs        # Rootkit detection
│   │   ├── command.rs          # Command execution
│   │   └── docker.rs           # Docker monitoring
│   ├── transport/
│   │   ├── mod.rs
│   │   ├── queue.rs            # Event buffering/queuing
│   │   ├── compression.rs      # Event compression
│   │   └── encryption.rs       # TLS management
│   └── platform/
│       ├── mod.rs
│       ├── linux.rs            # Linux-specific code
│       ├── windows.rs          # Windows-specific code
│       └── macos.rs            # macOS-specific code
```

### 6.2 Agent Configuration

```yaml
# zen-agent.yml
agent:
  name: "web-server-01"
  groups:
    - "web-servers"
    - "production"

server:
  address: "zen-siem.example.com"
  port: 5514
  enrollment_port: 5516
  protocol: "grpc"

  tls:
    verify: true
    ca_cert: "/etc/zen-siem/certs/ca.crt"

  reconnect:
    interval: 10          # seconds
    max_retries: 0        # 0 = infinite

modules:
  log_collector:
    enabled: true
    sources:
      - path: "/var/log/syslog"
        format: "syslog"
      - path: "/var/log/auth.log"
        format: "syslog"
      - path: "/var/log/nginx/access.log"
        format: "nginx"
      - path: "/var/log/nginx/error.log"
        format: "nginx_error"

  fim:
    enabled: true
    scan_interval: 3600     # seconds (Wazuh default: 43200)
    realtime: true          # Use inotify/fswatch
    directories:
      - path: "/etc"
        check_all: true
        report_changes: true
      - path: "/usr/bin"
        check_all: true
      - path: "/usr/sbin"
        check_all: true
    ignore:
      - "/etc/mtab"
      - "*.swp"
      - "*.log"

  inventory:
    enabled: true
    scan_interval: 3600
    collect:
      hardware: true
      os: true
      network: true
      packages: true
      ports: true
      processes: true

  sca:
    enabled: true
    scan_interval: 86400
    policies:
      - "cis-ubuntu-22.04"
      - "cis-docker"

  rootcheck:
    enabled: true
    scan_interval: 43200

  docker:
    enabled: false
    monitor_images: true
    monitor_containers: true
```

### 6.3 Agent Enrollment Protocol

```
1. Agent generates RSA key pair
2. Agent connects to enrollment_port (5516) with TLS
3. Agent sends: { name, groups, platform_info, public_key }
4. Server validates, creates agent record, returns:
   { agent_id, server_cert, agent_token }
5. Agent stores credentials in /etc/zen-siem/agent.key
6. Subsequent connections use agent_id + token + mutual TLS
```

### 6.4 Key Module: File Integrity Monitoring

Based on Wazuh's FIM (`src/syscheckd/`):

```rust
// Conceptual FIM implementation
pub struct FIMModule {
    config: FIMConfig,
    db: FIMDatabase,         // Local SQLite for baseline
    watcher: FileWatcher,    // inotify/fswatch wrapper
}

impl FIMModule {
    /// Perform a full scan of monitored directories
    pub async fn full_scan(&self) -> Result<Vec<FIMEvent>> {
        let mut events = Vec::new();
        for dir_config in &self.config.directories {
            for entry in WalkDir::new(&dir_config.path) {
                let metadata = self.compute_file_metadata(&entry)?;
                // Compare against stored baseline
                match self.db.get_baseline(&entry.path()) {
                    Some(baseline) => {
                        if metadata != baseline {
                            events.push(FIMEvent::Modified {
                                path: entry.path().to_owned(),
                                old: baseline,
                                new: metadata,
                            });
                        }
                    }
                    None => {
                        events.push(FIMEvent::Created {
                            path: entry.path().to_owned(),
                            metadata,
                        });
                    }
                }
                // Update baseline
                self.db.set_baseline(&entry.path(), &metadata)?;
            }
        }
        events
    }

    /// Real-time monitoring via inotify
    pub async fn watch_realtime(&self) -> Result<()> {
        let (tx, rx) = channel();
        for dir in &self.config.directories {
            self.watcher.watch(&dir.path, RecursiveMode::Recursive, tx.clone())?;
        }
        while let Ok(event) = rx.recv().await {
            let fim_event = self.process_fs_event(event)?;
            self.send_to_server(fim_event).await?;
        }
        Ok(())
    }

    fn compute_file_metadata(&self, entry: &DirEntry) -> Result<FileMetadata> {
        Ok(FileMetadata {
            size: entry.metadata()?.len(),
            permissions: entry.metadata()?.permissions().mode(),
            owner_uid: entry.metadata()?.uid(),
            owner_gid: entry.metadata()?.gid(),
            mtime: entry.metadata()?.modified()?,
            md5: compute_hash::<Md5>(entry.path())?,
            sha256: compute_hash::<Sha256>(entry.path())?,
        })
    }
}
```

### 6.5 Tasks

- [ ] Implement agent skeleton with module loading
- [ ] Build gRPC client with auto-reconnection
- [ ] Implement agent enrollment protocol
- [ ] Build log collector module (tail files, handle rotation)
- [ ] Build FIM module (full scan + real-time inotify)
- [ ] Build system inventory collector
- [ ] Build SCA module with CIS benchmark policies
- [ ] Implement local event queue with disk persistence
- [ ] Cross-compile for Linux, macOS, Windows
- [ ] Create installer packages (deb, rpm, msi)

---

## 7. Phase 3: Detection Engine

### 7.1 Rule System

Wazuh uses XML rules with levels 0-16. Zen SIEM uses YAML with Sigma compatibility.

#### Zen SIEM Rule Format

```yaml
# rules/ssh/brute-force.yml
id: "ZEN-SSH-001"
title: "SSH Brute Force Attempt"
description: "Multiple failed SSH login attempts from same source IP"
severity: "high"           # critical, high, medium, low, info
mitre:
  tactic: "credential-access"
  technique: "T1110.001"   # Brute Force: Password Guessing
tags:
  - "ssh"
  - "brute-force"
  - "authentication"

# Single-event match
match:
  event.module: "syslog"
  event.action: "authentication_failure"
  process.name: "sshd"

# Multi-event correlation
correlation:
  type: "threshold"
  group_by: "source.ip"
  threshold: 5
  timeframe: "5m"

# What to do when rule fires
response:
  alert: true
  severity_override: "critical"   # Escalate if threshold is very high
  actions:
    - type: "firewall_block"
      target: "{{ source.ip }}"
      duration: "1h"
    - type: "notification"
      channel: "slack"
      message: "SSH brute force from {{ source.ip }} against {{ host.name }}"
```

#### Default Rule Categories (Inspired by Wazuh `ruleset/`)

```
rules/
├── authentication/
│   ├── ssh-rules.yml
│   ├── pam-rules.yml
│   ├── sudo-rules.yml
│   └── windows-logon.yml
├── web/
│   ├── nginx-rules.yml
│   ├── apache-rules.yml
│   ├── sqli-detection.yml
│   └── xss-detection.yml
├── malware/
│   ├── rootkit-detection.yml
│   ├── suspicious-process.yml
│   └── crypto-miner.yml
├── network/
│   ├── port-scan.yml
│   ├── dns-tunneling.yml
│   └── c2-communication.yml
├── compliance/
│   ├── pci-dss.yml
│   ├── hipaa.yml
│   └── gdpr.yml
├── fim/
│   ├── critical-file-changes.yml
│   ├── binary-modifications.yml
│   └── config-tampering.yml
├── cloud/
│   ├── aws-cloudtrail.yml
│   ├── azure-activity.yml
│   └── gcp-audit.yml
└── system/
    ├── disk-space.yml
    ├── service-stopped.yml
    └── privilege-escalation.yml
```

### 7.2 Detection Engine Implementation

```rust
// zen-engine/src/detection/rule_engine.rs (conceptual)

pub struct DetectionEngine {
    rules: Vec<Rule>,
    correlation_engine: CorrelationEngine,
    sigma_converter: SigmaConverter,
}

impl DetectionEngine {
    pub fn evaluate(&self, event: &NormalizedEvent) -> Vec<Alert> {
        let mut alerts = Vec::new();

        for rule in &self.rules {
            // Check single-event match conditions
            if rule.matches(event) {
                // Check if correlation is needed
                if let Some(correlation) = &rule.correlation {
                    // Feed into correlation engine
                    if let Some(alert) = self.correlation_engine
                        .evaluate(rule, event, correlation) {
                        alerts.push(alert);
                    }
                } else {
                    // Immediate alert
                    alerts.push(Alert::from_rule(rule, event));
                }
            }
        }

        alerts
    }
}

pub struct CorrelationEngine {
    state: DashMap<String, CorrelationState>,  // Thread-safe hashmap
}

impl CorrelationEngine {
    pub fn evaluate(
        &self,
        rule: &Rule,
        event: &NormalizedEvent,
        config: &CorrelationConfig,
    ) -> Option<Alert> {
        let group_key = self.extract_group_key(event, &config.group_by);
        let state_key = format!("{}:{}", rule.id, group_key);

        let mut state = self.state
            .entry(state_key)
            .or_insert(CorrelationState::new(config.timeframe));

        state.add_event(event.timestamp);
        state.cleanup_expired();

        match config.correlation_type {
            CorrelationType::Threshold => {
                if state.count() >= config.threshold {
                    state.reset();
                    Some(Alert::from_correlation(rule, event, state.count()))
                } else {
                    None
                }
            }
            CorrelationType::Sequence => {
                // Match ordered sequence of events
                // ...
                None
            }
        }
    }
}
```

### 7.3 Sigma Rule Support

Native support for [Sigma rules](https://github.com/SigmaHQ/sigma) - the industry standard:

```rust
pub struct SigmaConverter {
    field_mapping: HashMap<String, String>,  // Sigma field -> ECS field
}

impl SigmaConverter {
    pub fn convert(&self, sigma_rule: &SigmaRule) -> Result<Rule> {
        // Convert Sigma YAML to internal rule format
        // Map Sigma fields to ECS fields
        // Convert Sigma detection logic to match conditions
    }
}
```

### 7.4 Tasks

- [ ] Define YAML rule schema and implement rule loader
- [ ] Build single-event matching engine with field operators (eq, ne, contains, regex, etc.)
- [ ] Build correlation engine (threshold, sequence, temporal)
- [ ] Implement Sigma rule converter
- [ ] Create 100+ default detection rules covering MITRE ATT&CK
- [ ] Build rule hot-reload (watch for file changes)
- [ ] Implement alert deduplication and suppression
- [ ] Add MITRE ATT&CK mapping to all rules

---

## 8. Phase 4: API Layer

### 8.1 API Architecture (FastAPI)

Based on Wazuh's API structure (`api/api/controllers/`) but modernized.

#### Directory: `zen-api/`

```
zen-api/
├── pyproject.toml
├── zen_api/
│   ├── __init__.py
│   ├── main.py                 # FastAPI app entry
│   ├── config.py               # API configuration
│   ├── auth/
│   │   ├── __init__.py
│   │   ├── jwt.py              # JWT token management
│   │   ├── rbac.py             # Role-based access control
│   │   ├── models.py           # User/Role models
│   │   └── middleware.py       # Auth middleware
│   ├── routers/
│   │   ├── __init__.py
│   │   ├── agents.py           # /api/v1/agents
│   │   ├── alerts.py           # /api/v1/alerts
│   │   ├── events.py           # /api/v1/events
│   │   ├── rules.py            # /api/v1/rules
│   │   ├── fim.py              # /api/v1/fim
│   │   ├── inventory.py        # /api/v1/inventory
│   │   ├── vulnerabilities.py  # /api/v1/vulnerabilities
│   │   ├── compliance.py       # /api/v1/compliance
│   │   ├── cluster.py          # /api/v1/cluster
│   │   ├── settings.py         # /api/v1/settings
│   │   └── dashboard.py        # /api/v1/dashboard
│   ├── services/
│   │   ├── __init__.py
│   │   ├── agent_service.py
│   │   ├── alert_service.py
│   │   ├── event_service.py
│   │   ├── rule_service.py
│   │   └── dashboard_service.py
│   ├── models/
│   │   ├── __init__.py
│   │   ├── agent.py
│   │   ├── alert.py
│   │   ├── event.py
│   │   └── rule.py
│   ├── db/
│   │   ├── __init__.py
│   │   ├── session.py          # SQLAlchemy async session
│   │   ├── models.py           # ORM models
│   │   └── migrations/         # Alembic migrations
│   └── websocket/
│       ├── __init__.py
│       └── realtime.py         # WebSocket for live events
```

### 8.2 API Endpoints

```
# Authentication
POST   /api/v1/auth/login              # Get JWT token
POST   /api/v1/auth/refresh            # Refresh token
POST   /api/v1/auth/logout             # Invalidate token

# Agents (like Wazuh's agent_controller.py)
GET    /api/v1/agents                  # List all agents
GET    /api/v1/agents/{id}             # Get agent details
POST   /api/v1/agents                  # Register agent
DELETE /api/v1/agents/{id}             # Remove agent
PUT    /api/v1/agents/{id}/group       # Assign agent to group
GET    /api/v1/agents/{id}/stats       # Agent statistics
POST   /api/v1/agents/{id}/restart     # Restart agent

# Alerts
GET    /api/v1/alerts                  # List alerts (paginated)
GET    /api/v1/alerts/{id}             # Alert details
PUT    /api/v1/alerts/{id}/status      # Update alert status
GET    /api/v1/alerts/summary          # Alert summary/counts
GET    /api/v1/alerts/top-mitre        # Top MITRE techniques

# Events
GET    /api/v1/events                  # Query events
GET    /api/v1/events/search           # Full-text search
WS     /api/v1/events/stream           # WebSocket live stream

# Rules
GET    /api/v1/rules                   # List rules
GET    /api/v1/rules/{id}              # Rule details
POST   /api/v1/rules                   # Create custom rule
PUT    /api/v1/rules/{id}              # Update rule
DELETE /api/v1/rules/{id}              # Delete custom rule
POST   /api/v1/rules/{id}/test         # Test rule against sample event

# File Integrity Monitoring
GET    /api/v1/fim/{agent_id}          # FIM events for agent
GET    /api/v1/fim/{agent_id}/files    # Monitored files
GET    /api/v1/fim/summary             # FIM summary

# Vulnerability Detection
GET    /api/v1/vulnerabilities         # All vulnerabilities
GET    /api/v1/vulnerabilities/{agent} # Per-agent vulnerabilities
GET    /api/v1/vulnerabilities/summary # Vulnerability summary

# System Inventory
GET    /api/v1/inventory/{agent}/packages  # Installed packages
GET    /api/v1/inventory/{agent}/ports     # Open ports
GET    /api/v1/inventory/{agent}/processes # Running processes
GET    /api/v1/inventory/{agent}/network   # Network interfaces

# Compliance
GET    /api/v1/compliance/sca             # SCA results
GET    /api/v1/compliance/sca/{agent}     # Per-agent SCA
GET    /api/v1/compliance/pci-dss         # PCI DSS mapping
GET    /api/v1/compliance/gdpr            # GDPR mapping

# Dashboard
GET    /api/v1/dashboard/overview         # Dashboard overview data
GET    /api/v1/dashboard/widgets/{id}     # Widget data
GET    /api/v1/dashboard/stats            # System statistics

# Settings
GET    /api/v1/settings                   # Current settings
PUT    /api/v1/settings                   # Update settings
GET    /api/v1/settings/cluster           # Cluster info
```

### 8.3 Tasks

- [ ] Set up FastAPI project with async SQLAlchemy
- [ ] Implement JWT authentication with refresh tokens
- [ ] Implement RBAC (admin, analyst, viewer roles)
- [ ] Build all CRUD endpoints for agents, alerts, events, rules
- [ ] Implement WebSocket endpoint for real-time event streaming
- [ ] Add pagination, filtering, sorting on all list endpoints
- [ ] Implement rate limiting and request validation
- [ ] Auto-generate OpenAPI docs
- [ ] Write API integration tests with pytest
- [ ] Set up Alembic database migrations

---

## 9. Phase 5: Web Dashboard

### 9.1 Dashboard Architecture (Next.js)

#### Directory: `zen-dashboard/`

```
zen-dashboard/
├── package.json
├── next.config.js
├── tailwind.config.ts
├── src/
│   ├── app/
│   │   ├── layout.tsx              # Root layout
│   │   ├── page.tsx                # Home/redirect
│   │   ├── login/
│   │   │   └── page.tsx            # Login page
│   │   ├── dashboard/
│   │   │   ├── layout.tsx          # Dashboard layout (sidebar)
│   │   │   ├── page.tsx            # Overview dashboard
│   │   │   ├── alerts/
│   │   │   │   ├── page.tsx        # Alert list
│   │   │   │   └── [id]/page.tsx   # Alert detail
│   │   │   ├── agents/
│   │   │   │   ├── page.tsx        # Agent list
│   │   │   │   └── [id]/page.tsx   # Agent detail
│   │   │   ├── events/
│   │   │   │   └── page.tsx        # Event explorer
│   │   │   ├── rules/
│   │   │   │   ├── page.tsx        # Rule management
│   │   │   │   └── editor/page.tsx # Rule editor
│   │   │   ├── fim/
│   │   │   │   └── page.tsx        # FIM dashboard
│   │   │   ├── vulnerabilities/
│   │   │   │   └── page.tsx        # Vuln dashboard
│   │   │   ├── compliance/
│   │   │   │   └── page.tsx        # Compliance dashboard
│   │   │   ├── inventory/
│   │   │   │   └── page.tsx        # System inventory
│   │   │   ├── mitre/
│   │   │   │   └── page.tsx        # MITRE ATT&CK matrix
│   │   │   ├── response/
│   │   │   │   └── page.tsx        # Active response
│   │   │   └── settings/
│   │   │       └── page.tsx        # Settings
│   │   └── api/                    # Next.js API routes (BFF)
│   ├── components/
│   │   ├── ui/                     # shadcn/ui components
│   │   ├── dashboard/
│   │   │   ├── Sidebar.tsx
│   │   │   ├── Header.tsx
│   │   │   ├── StatsCard.tsx
│   │   │   ├── AlertsChart.tsx
│   │   │   ├── AgentMap.tsx
│   │   │   ├── MitreMatrix.tsx
│   │   │   ├── EventTable.tsx
│   │   │   └── RealTimePanel.tsx
│   │   └── shared/
│   │       ├── DataTable.tsx
│   │       ├── SearchBar.tsx
│   │       └── TimeRangePicker.tsx
│   ├── lib/
│   │   ├── api-client.ts           # API client
│   │   ├── websocket.ts            # WebSocket client
│   │   └── utils.ts
│   ├── hooks/
│   │   ├── useAlerts.ts
│   │   ├── useAgents.ts
│   │   ├── useRealtime.ts
│   │   └── useWebSocket.ts
│   └── stores/
│       ├── auth-store.ts
│       ├── alert-store.ts
│       └── settings-store.ts
```

### 9.2 Dashboard Pages

#### Overview Dashboard
```
+----------------------------------------------------------+
|  ZEN SIEM                    [Search]    [User] [Settings]|
+------+---------------------------------------------------+
|      |  OVERVIEW                        Last 24h [v]      |
|      |                                                    |
| DASH |  [12,450]    [47]      [3]       [156]            |
|      |  Events      Alerts    Critical  Agents Online     |
| ALRT |                                                    |
|      |  +--- Alert Trend (24h) ----+ +-- Top Sources ---+|
| AGNT |  |  ████                    | | 10.0.0.5   (23)  ||
|      |  |  ████ ██                 | | 10.0.0.12  (15)  ||
| EVNT |  |  ████ ██ ████           | | 10.0.0.8   (11)  ||
|      |  +--------------------------+ +------------------+|
| RULE |                                                    |
|      |  +--- MITRE ATT&CK Heatmap ----------------------+|
| FIM  |  | Initial   Execution  Persistence  Priv Esc ... ||
|      |  | ██████    ████       ██████████    ████     ... ||
| VULN |  +------------------------------------------------+|
|      |                                                    |
| COMP |  +--- Recent Alerts -----+  +-- Agent Status ----+|
|      |  | CRIT SSH Brute Force  |  | ● 156 Active       ||
| MITR |  | HIGH Rootkit Found    |  | ○ 12 Disconnected  ||
|      |  | MED  Config Changed   |  | ◌ 3 Pending        ||
| RESP |  +-----------------------+  +--------------------+|
|      |                                                    |
| SETT |                                                    |
+------+---------------------------------------------------+
```

### 9.3 Tasks

- [ ] Set up Next.js 14 project with TypeScript
- [ ] Configure Tailwind CSS + shadcn/ui
- [ ] Build authentication flow (login, JWT, session management)
- [ ] Build dashboard layout (sidebar, header, main content)
- [ ] Build Overview page with stats cards and charts
- [ ] Build Alerts page with DataTable, filtering, status management
- [ ] Build Agents page with list/detail views
- [ ] Build Event Explorer with search and real-time streaming
- [ ] Build Rule Editor with YAML syntax highlighting
- [ ] Build FIM dashboard
- [ ] Build Vulnerability dashboard
- [ ] Build Compliance dashboard (PCI DSS, GDPR matrices)
- [ ] Build MITRE ATT&CK matrix visualization
- [ ] Build Settings page
- [ ] Implement WebSocket connection for real-time updates
- [ ] Add dark/light theme toggle
- [ ] Make fully responsive (mobile-friendly)

---

## 10. Phase 6: Integrations

### 10.1 Alert Integrations

Based on Wazuh's `wodles/` and `integrations/`:

```yaml
# integrations.yml
integrations:
  slack:
    enabled: true
    webhook_url_env: "ZEN_SLACK_WEBHOOK"
    channel: "#security-alerts"
    min_severity: "high"
    template: |
      :rotating_light: *{{ alert.title }}*
      Severity: {{ alert.severity }}
      Agent: {{ alert.agent.name }}
      Source: {{ alert.source.ip }}
      MITRE: {{ alert.mitre.technique }}

  pagerduty:
    enabled: true
    api_key_env: "ZEN_PAGERDUTY_KEY"
    service_id: "PXXXXXX"
    min_severity: "critical"

  email:
    enabled: true
    smtp_host: "smtp.example.com"
    smtp_port: 587
    from: "zen-siem@example.com"
    to:
      - "security-team@example.com"
    min_severity: "high"

  webhook:
    enabled: true
    url: "https://your-app.com/webhook"
    headers:
      Authorization: "Bearer ${ZEN_WEBHOOK_TOKEN}"
    min_severity: "medium"

  virustotal:
    enabled: true
    api_key_env: "ZEN_VT_API_KEY"
    # Auto-check file hashes from FIM events

  abuseipdb:
    enabled: true
    api_key_env: "ZEN_ABUSEIPDB_KEY"
    # Auto-check source IPs from alerts
```

### 10.2 Cloud Integrations

| Integration | Data Source | Wazuh Equivalent |
|---|---|---|
| AWS CloudTrail | API calls, IAM events | `wm_aws` |
| AWS GuardDuty | Threat findings | `wm_aws` |
| AWS VPC Flow Logs | Network flows | `wm_aws` |
| Azure Activity Logs | Resource operations | `wm_azure` |
| Azure Sentinel | Security events | `wm_azure` |
| GCP Audit Logs | Admin activity | `wm_gcp` |
| GitHub Audit Log | Repository events | `wm_github` |
| Office 365 | Email/SharePoint events | `wm_office365` |

### 10.3 Tasks

- [ ] Build Slack integration
- [ ] Build PagerDuty integration
- [ ] Build email notification system
- [ ] Build generic webhook integration
- [ ] Build VirusTotal hash lookup
- [ ] Build AbuseIPDB IP reputation check
- [ ] Build AWS CloudTrail ingestion
- [ ] Build Azure Activity Log ingestion
- [ ] Build GCP Audit Log ingestion
- [ ] Build Syslog receiver (UDP/TCP)
- [ ] Build OpenSearch/Elasticsearch output

---

## 11. Phase 7: Advanced Features

### 11.1 Vulnerability Scanner

Inspired by Wazuh's `src/wazuh_modules/vulnerability_scanner/`:

```
Agent collects installed packages (inventory module)
    ↓
Server receives package list
    ↓
Correlate against CVE databases:
  - NVD (National Vulnerability Database)
  - Ubuntu USN
  - Red Hat RHSA
  - Debian DSA
  - Windows KB
    ↓
Generate vulnerability alerts with:
  - CVE ID, CVSS score, severity
  - Affected package and version
  - Fix available (yes/no)
  - Remediation guidance
```

### 11.2 Security Configuration Assessment (SCA)

Inspired by Wazuh's `src/wazuh_modules/sca/`:

```yaml
# sca-policies/cis-ubuntu-22.04.yml
policy:
  id: "cis-ubuntu-2204"
  name: "CIS Ubuntu 22.04 LTS Benchmark"
  version: "1.0.0"
  description: "CIS benchmark for Ubuntu 22.04"

checks:
  - id: 1001
    title: "Ensure permissions on /etc/passwd are configured"
    description: "The /etc/passwd file should be 644 or more restrictive"
    rationale: "Prevents unauthorized users from modifying the file"
    remediation: "Run: chmod 644 /etc/passwd"
    compliance:
      pci_dss: ["2.2"]
      cis: ["6.1.2"]
    condition: all
    rules:
      - "f:/etc/passwd -> r:^-rw-r--r--"

  - id: 1002
    title: "Ensure SSH root login is disabled"
    condition: all
    rules:
      - "f:/etc/ssh/sshd_config -> r:^PermitRootLogin\\s+no$"
```

### 11.3 Active Response / SOAR

Built-in playbook engine for automated response:

```yaml
# playbooks/block-brute-force.yml
playbook:
  name: "Block Brute Force Attacker"
  trigger:
    rule_id: "ZEN-SSH-001"
    min_severity: "high"

  steps:
    - name: "Block IP on firewall"
      action: "firewall_block"
      target: "{{ source.ip }}"
      agent: "{{ agent.id }}"
      duration: "1h"

    - name: "Notify security team"
      action: "slack_notify"
      channel: "#incident-response"
      message: "Blocked {{ source.ip }} on {{ agent.name }} for SSH brute force"

    - name: "Create ticket"
      action: "webhook"
      url: "https://jira.example.com/rest/api/2/issue"
      method: "POST"
      body:
        project: "SEC"
        summary: "SSH Brute Force: {{ source.ip }}"
        priority: "High"

    - name: "Enrich with threat intel"
      action: "abuseipdb_check"
      ip: "{{ source.ip }}"
      save_result: "threat_intel"

    - name: "Auto-unblock after duration"
      action: "firewall_unblock"
      target: "{{ source.ip }}"
      agent: "{{ agent.id }}"
      delay: "1h"
```

### 11.4 Cluster / High Availability

```
                    +------------------+
                    |   Load Balancer  |
                    +--------+---------+
                             |
              +--------------+--------------+
              |              |              |
        +-----+-----+  +----+------+  +----+------+
        | Zen Node 1 |  | Zen Node 2|  | Zen Node 3|
        | (Leader)   |  | (Worker)  |  | (Worker)  |
        +-----+------+  +----+------+  +----+------+
              |              |              |
              +--------------+--------------+
                             |
                    +--------+---------+
                    | PostgreSQL (HA)  |
                    | + TimescaleDB   |
                    +------------------+
```

### 11.5 Tasks

- [ ] Build vulnerability scanner with CVE database sync
- [ ] Build SCA engine with CIS benchmark support
- [ ] Build playbook engine for automated response
- [ ] Build firewall block/unblock active responses
- [ ] Build cluster management with leader election
- [ ] Implement distributed event processing
- [ ] Build threat intelligence feed ingestion

---

## 12. Phase 8: Deployment & Operations

### 12.1 Docker Compose (Development)

```yaml
# docker-compose.yml
version: "3.8"

services:
  zen-engine:
    build: ./zen-engine
    ports:
      - "5514:5514"    # Agent connections
      - "5515:5515"    # Internal API
    volumes:
      - ./config:/etc/zen-siem
      - ./rules:/etc/zen-siem/rules
    depends_on:
      - postgres
      - redis
    environment:
      - ZEN_DB_PASSWORD=${DB_PASSWORD}

  zen-api:
    build: ./zen-api
    ports:
      - "8080:8080"
    depends_on:
      - postgres
      - redis
      - zen-engine
    environment:
      - ZEN_DB_PASSWORD=${DB_PASSWORD}
      - ZEN_JWT_SECRET=${JWT_SECRET}

  zen-dashboard:
    build: ./zen-dashboard
    ports:
      - "3000:3000"
    depends_on:
      - zen-api
    environment:
      - NEXT_PUBLIC_API_URL=http://zen-api:8080

  postgres:
    image: timescale/timescaledb:latest-pg16
    ports:
      - "5432:5432"
    volumes:
      - pg_data:/var/lib/postgresql/data
      - ./db/init.sql:/docker-entrypoint-initdb.d/init.sql
    environment:
      - POSTGRES_DB=zen_siem
      - POSTGRES_USER=zen_siem
      - POSTGRES_PASSWORD=${DB_PASSWORD}

  redis:
    image: redis:7-alpine
    ports:
      - "6379:6379"

volumes:
  pg_data:
```

### 12.2 Kubernetes (Production)

```
k8s/
├── namespace.yml
├── engine/
│   ├── deployment.yml
│   ├── service.yml
│   ├── hpa.yml                # Horizontal Pod Autoscaler
│   └── configmap.yml
├── api/
│   ├── deployment.yml
│   ├── service.yml
│   └── ingress.yml
├── dashboard/
│   ├── deployment.yml
│   ├── service.yml
│   └── ingress.yml
├── database/
│   ├── postgres-statefulset.yml
│   └── redis-deployment.yml
└── monitoring/
    ├── prometheus-config.yml
    └── grafana-dashboard.yml
```

### 12.3 Tasks

- [ ] Create Dockerfiles for all components
- [ ] Create docker-compose.yml for local development
- [ ] Create Kubernetes manifests for production
- [ ] Create Helm chart for easy deployment
- [ ] Set up CI/CD with GitHub Actions
- [ ] Create installation script (`install.sh`)
- [ ] Write operational runbooks
- [ ] Set up monitoring (Prometheus + Grafana)

---

## 13. Repository Structure

```
zen-siem/
├── README.md                    # Project overview
├── LICENSE                      # License (Apache 2.0 or MIT)
├── CONTRIBUTING.md              # Contribution guidelines
├── docker-compose.yml           # Local development
├── Makefile                     # Top-level build commands
│
├── zen-engine/                  # Core SIEM engine (Rust)
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs
│       ├── server/              # gRPC + API servers
│       ├── pipeline/            # Event processing pipeline
│       ├── detection/           # Rule matching engine
│       ├── storage/             # Database adapters
│       ├── config/              # Configuration
│       └── metrics/             # Prometheus metrics
│
├── zen-agent/                   # Endpoint agent (Rust)
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs
│       ├── agent/               # Core agent logic
│       ├── modules/             # Collection modules
│       ├── transport/           # Communication layer
│       └── platform/            # OS-specific code
│
├── zen-api/                     # REST API (Python/FastAPI)
│   ├── pyproject.toml
│   └── zen_api/
│       ├── main.py
│       ├── auth/                # Authentication & RBAC
│       ├── routers/             # API endpoints
│       ├── services/            # Business logic
│       ├── models/              # Data models
│       ├── db/                  # Database layer
│       └── websocket/           # Real-time streaming
│
├── zen-dashboard/               # Web UI (Next.js)
│   ├── package.json
│   └── src/
│       ├── app/                 # Pages (App Router)
│       ├── components/          # React components
│       ├── lib/                 # Utilities
│       ├── hooks/               # Custom hooks
│       └── stores/              # State management
│
├── rules/                       # Detection rules (YAML)
│   ├── authentication/
│   ├── web/
│   ├── malware/
│   ├── network/
│   ├── compliance/
│   ├── fim/
│   ├── cloud/
│   └── system/
│
├── sca-policies/                # Security assessment policies
│   ├── cis-ubuntu-2204.yml
│   ├── cis-rhel-9.yml
│   ├── cis-windows-2022.yml
│   └── cis-docker.yml
│
├── playbooks/                   # SOAR playbooks
│   ├── block-brute-force.yml
│   ├── isolate-host.yml
│   └── notify-critical.yml
│
├── config/                      # Default configurations
│   ├── zen-server.yml
│   ├── zen-agent.yml
│   └── integrations.yml
│
├── db/                          # Database schemas
│   ├── init.sql
│   └── migrations/
│
├── proto/                       # gRPC protocol definitions
│   ├── agent.proto
│   ├── events.proto
│   └── management.proto
│
├── k8s/                         # Kubernetes manifests
│   ├── helm-chart/
│   └── manifests/
│
├── scripts/                     # Utility scripts
│   ├── install.sh
│   ├── setup-dev.sh
│   └── generate-certs.sh
│
├── docs/                        # Documentation
│   ├── architecture.md
│   ├── api-reference.md
│   ├── agent-guide.md
│   ├── rule-writing.md
│   └── deployment-guide.md
│
└── tests/                       # Integration tests
    ├── e2e/
    └── load/
```

---

## 14. Database Schema

### 14.1 PostgreSQL Core Tables

```sql
-- Agents
CREATE TABLE agents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,
    ip_address INET,
    os_name VARCHAR(100),
    os_version VARCHAR(100),
    agent_version VARCHAR(50),
    status VARCHAR(20) DEFAULT 'pending',  -- pending, active, disconnected
    groups TEXT[],
    last_seen TIMESTAMPTZ,
    registered_at TIMESTAMPTZ DEFAULT NOW(),
    config JSONB DEFAULT '{}'
);

-- Users (for dashboard/API)
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username VARCHAR(100) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(50) DEFAULT 'viewer',  -- admin, analyst, viewer
    is_active BOOLEAN DEFAULT true,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    last_login TIMESTAMPTZ
);

-- Rules
CREATE TABLE rules (
    id VARCHAR(100) PRIMARY KEY,        -- e.g., "ZEN-SSH-001"
    title VARCHAR(500) NOT NULL,
    description TEXT,
    severity VARCHAR(20) NOT NULL,      -- critical, high, medium, low, info
    mitre_tactic VARCHAR(100),
    mitre_technique VARCHAR(100),
    tags TEXT[],
    rule_yaml TEXT NOT NULL,
    is_custom BOOLEAN DEFAULT false,
    enabled BOOLEAN DEFAULT true,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Agent Groups
CREATE TABLE agent_groups (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(100) UNIQUE NOT NULL,
    description TEXT,
    config_overrides JSONB DEFAULT '{}',
    created_at TIMESTAMPTZ DEFAULT NOW()
);
```

### 14.2 TimescaleDB Time-Series Tables

```sql
-- Events (hypertable - TimescaleDB)
CREATE TABLE events (
    time TIMESTAMPTZ NOT NULL,
    agent_id UUID REFERENCES agents(id),
    module VARCHAR(50) NOT NULL,        -- syslog, fim, inventory, sca, etc.
    source VARCHAR(500),
    raw_log TEXT,
    parsed JSONB NOT NULL,              -- ECS-normalized event data
    enrichments JSONB DEFAULT '{}'      -- GeoIP, threat intel, etc.
);
SELECT create_hypertable('events', 'time');
CREATE INDEX idx_events_agent ON events (agent_id, time DESC);
CREATE INDEX idx_events_module ON events (module, time DESC);
CREATE INDEX idx_events_parsed ON events USING GIN (parsed);

-- Alerts (hypertable)
CREATE TABLE alerts (
    time TIMESTAMPTZ NOT NULL,
    id UUID DEFAULT gen_random_uuid(),
    rule_id VARCHAR(100) REFERENCES rules(id),
    agent_id UUID REFERENCES agents(id),
    severity VARCHAR(20) NOT NULL,
    title VARCHAR(500) NOT NULL,
    description TEXT,
    mitre_tactic VARCHAR(100),
    mitre_technique VARCHAR(100),
    source_event JSONB,
    status VARCHAR(20) DEFAULT 'new',   -- new, acknowledged, resolved, false_positive
    assigned_to UUID REFERENCES users(id),
    resolved_at TIMESTAMPTZ
);
SELECT create_hypertable('alerts', 'time');
CREATE INDEX idx_alerts_severity ON alerts (severity, time DESC);
CREATE INDEX idx_alerts_status ON alerts (status, time DESC);
CREATE INDEX idx_alerts_agent ON alerts (agent_id, time DESC);

-- FIM Events (hypertable)
CREATE TABLE fim_events (
    time TIMESTAMPTZ NOT NULL,
    agent_id UUID REFERENCES agents(id),
    file_path TEXT NOT NULL,
    event_type VARCHAR(20),             -- created, modified, deleted
    size_before BIGINT,
    size_after BIGINT,
    md5_before VARCHAR(32),
    md5_after VARCHAR(32),
    sha256_before VARCHAR(64),
    sha256_after VARCHAR(64),
    permissions_before VARCHAR(20),
    permissions_after VARCHAR(20),
    owner_before VARCHAR(100),
    owner_after VARCHAR(100),
    diff TEXT                            -- Content diff (if enabled)
);
SELECT create_hypertable('fim_events', 'time');

-- Vulnerabilities
CREATE TABLE vulnerabilities (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id UUID REFERENCES agents(id),
    cve_id VARCHAR(20) NOT NULL,
    package_name VARCHAR(255),
    package_version VARCHAR(100),
    fixed_version VARCHAR(100),
    severity VARCHAR(20),
    cvss_score DECIMAL(3,1),
    description TEXT,
    detected_at TIMESTAMPTZ DEFAULT NOW(),
    status VARCHAR(20) DEFAULT 'open'   -- open, patched, ignored
);

-- SCA Results
CREATE TABLE sca_results (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id UUID REFERENCES agents(id),
    policy_id VARCHAR(100),
    check_id INTEGER,
    title VARCHAR(500),
    result VARCHAR(20),                 -- passed, failed, not_applicable
    remediation TEXT,
    compliance_tags JSONB,
    scanned_at TIMESTAMPTZ DEFAULT NOW()
);

-- Data retention policy (auto-delete old events)
SELECT add_retention_policy('events', INTERVAL '90 days');
SELECT add_retention_policy('alerts', INTERVAL '365 days');
SELECT add_retention_policy('fim_events', INTERVAL '180 days');

-- Continuous aggregates for dashboard performance
CREATE MATERIALIZED VIEW alerts_hourly
WITH (timescaledb.continuous) AS
SELECT
    time_bucket('1 hour', time) AS hour,
    severity,
    count(*) as alert_count,
    count(DISTINCT agent_id) as affected_agents
FROM alerts
GROUP BY hour, severity;
```

---

## 15. API Specification

### 15.1 gRPC Protocol (Agent <-> Server)

```protobuf
// proto/agent.proto
syntax = "proto3";
package zen.agent;

service AgentService {
    // Agent enrollment
    rpc Enroll(EnrollRequest) returns (EnrollResponse);

    // Bidirectional streaming for events
    rpc EventStream(stream EventBatch) returns (stream ServerCommand);

    // Heartbeat
    rpc Heartbeat(HeartbeatRequest) returns (HeartbeatResponse);
}

message EnrollRequest {
    string agent_name = 1;
    repeated string groups = 2;
    PlatformInfo platform = 3;
    bytes public_key = 4;
}

message EnrollResponse {
    string agent_id = 1;
    bytes server_certificate = 2;
    string agent_token = 3;
}

message EventBatch {
    string agent_id = 1;
    repeated Event events = 2;
}

message Event {
    string module = 1;          // "syslog", "fim", "inventory", etc.
    int64 timestamp = 2;        // Unix timestamp (nanoseconds)
    bytes payload = 3;          // JSON-encoded event data
}

message ServerCommand {
    oneof command {
        ConfigUpdate config_update = 1;
        ExecuteCommand execute = 2;
        RestartAgent restart = 3;
    }
}

message HeartbeatRequest {
    string agent_id = 1;
    AgentStats stats = 2;       // CPU, memory, event counts
}

message HeartbeatResponse {
    bool acknowledged = 1;
    int64 server_time = 2;
}
```

---

## 16. Security Considerations

### 16.1 Authentication & Encryption

| Layer | Security Measure |
|---|---|
| Agent <-> Server | Mutual TLS (mTLS) + agent tokens |
| API | JWT with RS256 signing |
| Dashboard | HTTPS + CSRF protection + CSP headers |
| Database | Encrypted connections + encrypted at rest |
| Secrets | Environment variables or Vault integration |
| Passwords | Argon2id hashing |

### 16.2 RBAC Model

```
Roles:
  admin:      Full access to all resources
  analyst:    Read/write alerts, read agents/events, manage rules
  viewer:     Read-only access to dashboards and alerts
  api_only:   Programmatic access, scoped per endpoint
```

### 16.3 Security Checklist

- [ ] All agent communication encrypted with TLS 1.3
- [ ] Agent enrollment requires approval or pre-shared key
- [ ] API rate limiting (100 req/min per user)
- [ ] Input validation on all API endpoints
- [ ] SQL injection prevention (parameterized queries via ORM)
- [ ] XSS prevention (React auto-escaping + CSP)
- [ ] CSRF protection on all state-changing endpoints
- [ ] Audit logging for all admin actions
- [ ] Secrets never stored in plaintext
- [ ] Dependency scanning in CI/CD

---

## 17. Testing Strategy

### 17.1 Test Pyramid

```
              /  E2E Tests  \           ← 10% (Playwright)
             / Integration    \         ← 30% (pytest, cargo test)
            / Unit Tests        \       ← 60% (per-component)
```

### 17.2 Test Types

| Component | Framework | What to Test |
|---|---|---|
| Zen Engine (Rust) | `cargo test` + `criterion` | Pipeline, parsers, detection, correlation |
| Zen Agent (Rust) | `cargo test` | Modules, transport, enrollment |
| Zen API (Python) | `pytest` + `httpx` | Endpoints, auth, RBAC, WebSocket |
| Zen Dashboard (TS) | `vitest` + `Playwright` | Components, pages, E2E flows |
| Integration | `docker-compose` + `pytest` | Full pipeline, agent-to-dashboard |
| Load | `k6` or `locust` | Throughput, latency under load |

### 17.3 Key Test Scenarios

- [ ] Agent enrollment and communication
- [ ] Event processing pipeline (raw log -> alert)
- [ ] Rule matching correctness (100+ test cases)
- [ ] Correlation engine with time windows
- [ ] FIM detection of file changes
- [ ] API authentication and authorization
- [ ] WebSocket real-time event delivery
- [ ] Dashboard rendering and interaction
- [ ] Cluster failover
- [ ] 10K+ events/second throughput test

---

## 18. Development Roadmap

### MVP (Months 1-3) - "First Alert"
**Goal**: Agent sends logs -> Engine detects threats -> Dashboard shows alerts

- [ ] Zen Engine: gRPC server, basic syslog parser, 10 detection rules
- [ ] Zen Agent: Log collector module, basic enrollment
- [ ] Zen API: Auth, agents CRUD, alerts CRUD, events query
- [ ] Zen Dashboard: Login, Overview, Alerts page, Agents page
- [ ] Docker Compose deployment
- [ ] 50+ unit tests

### Beta (Months 4-6) - "Full Visibility"
**Goal**: Complete endpoint monitoring with all core modules

- [ ] FIM module (agent + dashboard)
- [ ] System inventory module
- [ ] Vulnerability scanner
- [ ] SCA module
- [ ] 100+ detection rules with MITRE mapping
- [ ] Sigma rule support
- [ ] Event Explorer with search
- [ ] Slack/email integrations
- [ ] MITRE ATT&CK matrix view

### GA (Months 7-9) - "Production Ready"
**Goal**: Enterprise-ready with HA, compliance, and automation

- [ ] Cluster mode / HA
- [ ] Active response / SOAR playbooks
- [ ] Compliance dashboards (PCI DSS, GDPR)
- [ ] Cloud integrations (AWS, Azure, GCP)
- [ ] Kubernetes deployment (Helm chart)
- [ ] Performance optimization (10K+ EPS)
- [ ] Full documentation
- [ ] Windows + macOS agent support

### Post-GA - "Advanced Capabilities"
- [ ] ML-based anomaly detection
- [ ] UEBA (User Entity Behavior Analytics)
- [ ] Threat hunting notebooks
- [ ] Multi-tenant support
- [ ] Marketplace for community rules/integrations
- [ ] Mobile app for alerts

---

## Quick Start Commands

```bash
# Clone and set up
git clone https://github.com/YOUR_ORG/zen-siem.git
cd zen-siem

# Start all services locally
docker-compose up -d

# Access dashboard
open http://localhost:3000

# Default credentials
# Username: admin
# Password: ZenSIEM2024!

# Install agent on endpoint
curl -s https://your-server/install.sh | sudo bash
zen-agent enroll --server zen-siem.example.com --name "my-server"
```

---

## Key Metrics & Goals

| Metric | Target |
|---|---|
| Event throughput | 10,000+ events/sec |
| Alert latency | < 1 second (raw event to alert) |
| Agent footprint | < 50MB RAM, < 1% CPU |
| Agent binary size | < 20MB |
| Dashboard load time | < 2 seconds |
| API response time | < 200ms (p95) |
| Uptime | 99.9% (with cluster) |
| Data retention | 90 days events, 1 year alerts |

---

*This plan was generated after a comprehensive review of the Wazuh v5.0.0 codebase (500K+ lines of C/C++/Python). It distills the essential SIEM architecture into a modern, buildable plan using Rust, Python, TypeScript, and PostgreSQL.*

*Built with purpose. Secured by design. **Zen SIEM**.*
