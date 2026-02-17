# InfraSage Pro - Technical Architecture & Documentation

## 🎯 Purpose

**InfraSage** is an AI-powered DevSecOps platform that automates infrastructure-as-code generation, security scanning, and cloud deployment workflows. It transforms natural language descriptions into production-ready Terraform code with comprehensive security validation and real cloud deployment capabilities.

### Key Value Propositions
- **10x Faster Infrastructure Provisioning**: Generate Terraform code in seconds vs hours of manual coding
- **Built-in Security**: Triple-scanner validation (Checkov, tfsec, Terrascan) catches issues before deployment
- **Multi-Cloud Support**: Deploy to AWS or Azure with credential validation
- **Production-Ready**: Real Terraform execution, drift detection, and Prometheus monitoring

---

## 🏗️ System Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                         InfraSage Platform                       │
├─────────────────────────────────────────────────────────────────┤
│                                                                   │
│  ┌──────────────┐      ┌──────────────┐      ┌──────────────┐  │
│  │   Frontend   │      │   AI Engine  │      │  Security    │  │
│  │  (Streamlit) │─────▶│  (LLM APIs)  │─────▶│  Scanners    │  │
│  └──────────────┘      └──────────────┘      └──────────────┘  │
│         │                      │                      │          │
│         │                      │                      │          │
│         ▼                      ▼                      ▼          │
│  ┌──────────────┐      ┌──────────────┐      ┌──────────────┐  │
│  │ Auth System  │      │  Terraform   │      │    Cloud     │  │
│  │  (Login/UI)  │      │   Engine     │      │  Providers   │  │
│  └──────────────┘      └──────────────┘      └──────────────┘  │
│         │                      │                      │          │
│         │                      │                      │          │
│         └──────────────────────┴──────────────────────┘          │
│                                │                                 │
│                                ▼                                 │
│                    ┌───────────────────────┐                    │
│                    │  Monitoring & Metrics │                    │
│                    │ (Prometheus/Grafana)  │                    │
│                    └───────────────────────┘                    │
└─────────────────────────────────────────────────────────────────┘
                               │
                               │ Deploy to
                               ▼
                    ┌──────────────────────┐
                    │   Cloud Infrastructure│
                    │   AWS  │  Azure       │
                    └──────────────────────┘
```

---

## 📦 Tech Stack

### Frontend Layer
| Technology | Version | Purpose |
|------------|---------|---------|
| **Streamlit** | Latest | Web UI framework for rapid app development |
| **Jinja2** | Latest | Template engine for prompt formatting |
| **Matplotlib** | Latest | Monitoring charts and visualizations |
| **NumPy** | Latest | Data processing for metrics |

### AI/LLM Layer
| Technology | Version | Purpose |
|------------|---------|---------|
| **OpenAI API** | Latest | GPT-3.5, GPT-4, GPT-4-Turbo models |
| **Anthropic Claude** | Latest | Claude-3 Sonnet, Opus models |
| **Google Gemini** | Latest | Gemini Pro, 1.5-Pro, 1.5-Flash models |

### Cloud Integration Layer
| Technology | Version | Purpose |
|------------|---------|---------|
| **boto3** | Latest | AWS SDK for Python - credential validation & resource management |
| **azure-identity** | Latest | Azure authentication |
| **azure-mgmt-resource** | Latest | Azure resource management |
| **google-cloud-storage** | Latest | GCP SDK (future use) |

### Infrastructure Layer
| Technology | Version | Purpose |
|------------|---------|---------|
| **Terraform** | 1.7+ | Infrastructure as Code engine |
| **python-terraform** | Latest | Python wrapper for Terraform CLI |

### Security Layer
| Technology | Version | Purpose |
|------------|---------|---------|
| **Checkov** | 3.2+ | Policy-as-code scanner (Python-based) |
| **tfsec** | 1.28+ | Static analysis for Terraform (Binary) |
| **Terrascan** | 1.19+ | Multi-cloud security scanner (Binary) |

### Monitoring Layer
| Technology | Version | Purpose |
|------------|---------|---------|
| **prometheus-client** | Latest | Metrics export for Prometheus |
| **prometheus-api-client** | Latest | Prometheus API interaction |
| **grafana-api** | Latest | Grafana dashboard management |

---

## 🔧 Component Architecture

### 1. Authentication System (`app.py` lines 162-350)

**Purpose**: Secure user authentication with multiple login methods

**Components**:
- **Password Authentication**: SHA-256 hashed credentials
- **Gmail OAuth**: Simulated OAuth flow (demo mode)
- **Demo Login**: Quick access for testing
- **Session Management**: Streamlit session state for user data

**Flow**:
```
User Login → verify_credentials() → Session State → Main App
                                        ↓
                              Store: username, login_method
```

---

### 2. AI Code Generation Engine (`app.py` lines 351-535)

**Purpose**: Transform natural language to Terraform code using LLM APIs

**Architecture**:
```
User Prompt
    ↓
Jinja2 Template (System Prompt Formatting)
    ↓
LLM Provider Selection (OpenAI/Anthropic/Gemini)
    ↓
API Call (generate_with_openai/anthropic/gemini)
    ↓
Terraform HCL Code Output
    ↓
Save to Generation History
```

**Key Functions**:
- `generate_iac_with_api()`: Main orchestrator
- `generate_with_openai()`: OpenAI ChatCompletion API
- `generate_with_anthropic()`: Anthropic Messages API
- `generate_with_gemini()`: Google Generative AI API
- `generate_terraform_from_prompt()`: Template-based fallback

**Prompt Engineering**:
- System role: "Expert DevOps engineer"
- Requirements: Security best practices, proper tagging, comments
- Output format: Pure HCL (no markdown)

---

### 3. Security Scanning System (`app.py` lines 536-780)

**Purpose**: Multi-scanner security validation of Terraform code

**Architecture**:
```
Terraform Code
    ↓
Temporary Directory Creation
    ↓
Write main.tf
    ↓
┌────────────┬────────────┬────────────┐
│  Checkov   │   tfsec    │ Terrascan  │
│  (Python)  │  (Binary)  │  (Binary)  │
└────────────┴────────────┴────────────┘
    ↓            ↓             ↓
    └────────────┴─────────────┘
              ↓
    Aggregate Results
              ↓
    Parse & Categorize by Severity
    (CRITICAL, HIGH, MEDIUM, LOW)
              ↓
    Display to User
```

**Scanner Details**:

**Checkov**:
- Language: Python
- Install: `pip install checkov`
- Output: JSON with remediation steps
- Focus: AWS/Azure/GCP best practices

**tfsec**:
- Language: Go (Binary)
- Install: `choco install tfsec`
- Output: JSON with severity levels
- Focus: Fast static analysis

**Terrascan**:
- Language: Go (Binary)
- Install: Download from GitHub
- Output: JSON with OPA policy violations
- Focus: Multi-cloud compliance

**Aggregation Logic**:
```python
for each scanner:
    if installed:
        run scan → parse results → extract findings
aggregate all findings → calculate compliance %
```

---

### 4. Terraform Execution Engine (`app.py` lines 781-950)

**Purpose**: Execute actual Terraform workflows for cloud deployment

**Workflow**:
```
1. Pre-flight Checks
   ├─ Terraform installed? ✓
   ├─ Cloud credentials configured? ✓
   └─ Valid Terraform code? ✓

2. Initialize
   ├─ Create temp directory
   ├─ Write main.tf
   └─ terraform init (download providers)

3. Plan
   ├─ terraform plan -no-color
   ├─ Parse output
   └─ Show resources to create/modify/destroy

4. Apply (manual confirmation)
   ├─ User reviews plan
   ├─ Confirms deployment
   ├─ terraform apply -auto-approve
   └─ Report success/failure

5. Cleanup
   └─ Remove temp directory
```

**Safety Features**:
- Temporary directory isolation
- Timeout protection (60s init, 120s plan, 300s apply)
- Manual confirmation required for apply
- Clear warnings about billable resources

---

### 5. Cloud Provider Integration (`app.py` lines 162-218, 1143-1212)

**Purpose**: Manage cloud credentials and validate connections

**AWS Integration**:
```
User Input:
├─ Access Key ID
├─ Secret Access Key
├─ Region (us-east-1, us-west-2, etc.)
└─ Session Token (optional)
    ↓
Save to Session State
    ↓
Test Connection:
├─ Create boto3 session
├─ Call sts.get_caller_identity()
├─ Verify account access
└─ Return ✅ or ❌
    ↓
Export as Environment Variables (for Terraform)
```

**Azure Integration**:
```
User Input:
├─ Subscription ID
├─ Tenant ID
├─ Client ID (Service Principal)
└─ Client Secret
    ↓
Save to Session State
    ↓
Test Connection:
├─ Create ClientSecretCredential
├─ Create ResourceManagementClient
├─ List resource groups
└─ Return ✅ or ❌
    ↓
Use for Terraform provider authentication
```

---

### 6. Monitoring & Drift Detection (`monitoring.py`)

**Purpose**: Production observability and infrastructure drift detection

**Prometheus Metrics**:
```python
# Counters (always increase)
- infrasage_code_generations_total
- infrasage_terraform_deployments_total

# Gauges (can increase/decrease)
- infrasage_security_findings{severity="CRITICAL|HIGH|MEDIUM|LOW"}
- infrasage_drift_resources_total
- infrasage_compliance_rate (0-100)
- infrasage_active_users

# Histograms (distribution)
- infrasage_scan_duration_seconds
```

**Drift Detection Flow**:
```
Deployed Infrastructure (with terraform.tfstate)
    ↓
terraform plan -detailed-exitcode
    ↓
Exit Code 2 → Drift Detected
    ↓
Parse plan output:
├─ Resource changes
├─ Attribute modifications
└─ Drift type classification
    ↓
Report:
├─ Resources scanned
├─ Drifted resources count
└─ Detailed drift list
```

**Grafana Integration**:
- Dashboard JSON template provided
- 6 panels: Generations, Security, Drift, Deployments, Compliance, Users
- Auto-refresh every 10 seconds

---

## 🔄 Data Flow

### End-to-End Workflow

```
┌──────────────────────────────────────────────────────────────┐
│ STEP 1: Code Generation                                      │
├──────────────────────────────────────────────────────────────┤
│ User Prompt → LLM API → Terraform Code → Session State      │
│ Metrics: code_generations_total++                            │
└──────────────────────────────────────────────────────────────┘
                            ↓
┌──────────────────────────────────────────────────────────────┐
│ STEP 2: Security Scanning                                    │
├──────────────────────────────────────────────────────────────┤
│ Terraform Code → 3 Scanners → Aggregated Findings           │
│ Metrics: security_findings{severity}++ , scan_duration       │
└──────────────────────────────────────────────────────────────┘
                            ↓
┌──────────────────────────────────────────────────────────────┐
│ STEP 3: User Review & Fix                                    │
├──────────────────────────────────────────────────────────────┤
│ IF compliance < 80%:                                         │
│   → Regenerate code with more specific requirements          │
│   → Loop back to Step 1                                      │
└──────────────────────────────────────────────────────────────┘
                            ↓
┌──────────────────────────────────────────────────────────────┐
│ STEP 4: Deployment                                           │
├──────────────────────────────────────────────────────────────┤
│ terraform init → plan → review → apply                       │
│ Metrics: terraform_deployments_total++                       │
│ Cloud: Create actual resources in AWS/Azure                  │
└──────────────────────────────────────────────────────────────┘
                            ↓
┌──────────────────────────────────────────────────────────────┐
│ STEP 5: Monitoring & Drift Detection                         │
├──────────────────────────────────────────────────────────────┤
│ Prometheus scrapes metrics → Grafana visualizes             │
│ Drift detection → Compare state vs live resources           │
│ Metrics: drift_resources_total                               │
└──────────────────────────────────────────────────────────────┘
```

---

## 📁 File Structure

```
InfraSage/
├── app.py (1,469 lines)          # Main application
│   ├── Config class              # System configuration
│   ├── Authentication            # Login system
│   ├── LLM Integration           # AI code generation
│   ├── Security Scanners         # Checkov/tfsec/Terrascan
│   ├── Terraform Engine          # Execution workflow
│   ├── Cloud Integration         # AWS/Azure management
│   └── UI Components             # Streamlit frontend
│
├── monitoring.py                 # Prometheus & drift detection
│   ├── Metrics export
│   ├── Drift detection
│   └── Grafana integration
│
├── requirements.txt              # Python dependencies (17 packages)
├── .env.example                  # Environment variables template
├── prometheus.yml                # Prometheus configuration
├── grafana_dashboard.json        # Grafana dashboard template
│
├── README.md                     # User guide
├── INSTALL.md                    # Installation steps
├── DEPLOYMENT_GUIDE.md           # AWS/Azure deployment examples
├── MONITORING_SETUP.md           # Prometheus/Grafana setup
├── USAGE_MONITORING.md           # Monitoring feature guide
└── ARCHITECTURE.md               # This file
```

---

## 🔐 Security Architecture

### Authentication Layer
- **Password Storage**: SHA-256 hashing (not plaintext)
- **Session Management**: Ephemeral (cleared on logout)
- **API Keys**: Password input fields, stored in session state only

### Cloud Credentials
- **Storage**: Session state (in-memory, not persistent)
- **Validation**: Pre-deployment credential testing
- **Scope**: Minimal required permissions

### Code Execution
- **Terraform Isolation**: Temporary directories
- **Scanner Isolation**: Subprocess execution with timeouts
- **Environment Variables**: Injected at runtime, not hardcoded

### Best Practices Enforced
1. Never commit credentials to version control
2. Use separate accounts for dev/prod
3. Rotate keys every 90 days
4. Enable CloudTrail/Azure Monitor for audit logs
5. Apply least-privilege IAM policies

---

## 🎨 UI/UX Design

### Layout Structure
```
┌─────────────────────────────────────────────────────────┐
│ 🛡️ InfraSage Pro                                       │
├──────────────┬──────────────────────────────────────────┤
│              │                                          │
│   SIDEBAR    │           MAIN CONTENT AREA             │
│              │                                          │
│ ┌──────────┐ │  ┌────────────────────────────────┐    │
│ │ User     │ │  │  Tab 1: Chat & Generate       │    │
│ │ Info     │ │  ├────────────────────────────────┤    │
│ └──────────┘ │  │  Tab 2: Security Audit        │    │
│              │  ├────────────────────────────────┤    │
│ ┌──────────┐ │  │  Tab 3: Pipeline & Deploy     │    │
│ │ AI Model │ │  ├────────────────────────────────┤    │
│ │ Config   │ │  │  Tab 4: Monitoring            │    │
│ └──────────┘ │  └────────────────────────────────┘    │
│              │                                          │
│ ┌──────────┐ │                                          │
│ │ Cloud    │ │                                          │
│ │ Config   │ │                                          │
│ └──────────┘ │                                          │
│              │                                          │
│ ┌──────────┐ │                                          │
│ │ Deploy   │ │                                          │
│ │ Mode     │ │                                          │
│ └──────────┘ │                                          │
│              │                                          │
│ ┌──────────┐ │                                          │
│ │ System   │ │                                          │
│ │ Status   │ │                                          │
│ └──────────┘ │                                          │
└──────────────┴──────────────────────────────────────────┘
```

### Color Scheme
- **Primary**: Gradient (Cyan #00D4FF → Green #00FF88)
- **Background**: Dark (#1e1e1e, #2d2d2d)
- **Accent**: Cyan (#00D4FF)
- **Success**: Green (#00FF88)
- **Warning**: Yellow (#FFD700)
- **Error**: Red (#FF4444)
- **Status Indicators**:
  - ✅ Green (online/success)
  - ❌ Red (offline/error)
  - ⚠️ Yellow (warning)
  - ⚪ Gray (neutral)

---

## 🚀 Deployment Modes

### 1. Simulation Mode (Default)
- **Purpose**: Safe testing without cloud costs
- **Features**:
  - Mock GitOps pipeline
  - Simulated drift reports
  - No actual resources created
- **Use Case**: Development, demos, training

### 2. Real Terraform Mode
- **Purpose**: Actual cloud deployment
- **Prerequisites**:
  - Terraform CLI installed
  - Cloud credentials configured & tested
  - Security scan passed (recommended >80% compliance)
- **Process**:
  - Real `terraform init/plan/apply`
  - Actual resources created in AWS/Azure
  - Billable infrastructure
- **Use Case**: Production deployments

---

## 📊 Metrics & Observability

### Application Metrics (Prometheus)
```
# Infrastructure Activity
infrasage_code_generations_total        # Total code generated
infrasage_terraform_deployments_total   # Successful deployments

# Security Posture
infrasage_security_findings{severity="CRITICAL"}  # Critical issues
infrasage_security_findings{severity="HIGH"}      # High issues
infrasage_compliance_rate                         # 0-100%

# Infrastructure Health
infrasage_drift_resources_total         # Resources drifted from state

# System Health
infrasage_active_users                  # Current logged-in users
infrasage_scan_duration_seconds         # Scanner performance
```

### Grafana Dashboards
- **Infrastructure Generations**: Line graph, trends over time
- **Security Findings**: Multi-line by severity
- **Drift Detection**: Big number, current count
- **Deployments**: Counter, total successful applies
- **Compliance Rate**: Gauge, 0-100%
- **Active Users**: Stat, current count

---

## 🔌 Integration Points

### 1. External APIs
- **OpenAI**: ChatCompletion API (gpt-3.5-turbo, gpt-4)
- **Anthropic**: Messages API (claude-3)
- **Google**: Generative AI API (gemini-pro)

### 2. Cloud Providers
- **AWS**: boto3 SDK → STS, S3, EC2, VPC, etc.
- **Azure**: Azure SDK → Resource Manager, Storage, Compute

### 3. Infrastructure Tools
- **Terraform**: CLI via subprocess
- **Checkov**: Python library
- **tfsec**: Binary via subprocess
- **Terrascan**: Binary via subprocess

### 4. Monitoring Stack
- **Prometheus**: Metrics scraping on port 9090
- **Grafana**: Dashboard visualization on port 3000
- **Push Gateway**: (Optional) For batch job metrics

---

## 🎯 Use Cases

### 1. Rapid Prototyping
**Scenario**: DevOps team needs to quickly test infrastructure patterns
- Generate code with AI → Review → Deploy to dev account
- **Time**: 5 minutes vs 2 hours manual coding

### 2. Security-First Development
**Scenario**: Compliance team requires all infrastructure to pass security scans
- Generate → Scan with 3 tools → Fix issues → Deploy
- **Benefit**: Catch vulnerabilities before production

### 3. Multi-Cloud Migration
**Scenario**: Moving from AWS to Azure
- Generate AWS infrastructure → Switch to Azure provider → Regenerate
- **Benefit**: Consistent patterns across clouds

### 4. Infrastructure Drift Management
**Scenario**: Detect unauthorized manual changes
- Deploy with Terraform → Run periodic drift detection → Alert on changes
- **Benefit**: Maintain infrastructure compliance

### 5. Developer Self-Service
**Scenario**: Developers need infrastructure without ops team bottleneck
- Natural language request → AI generates → Security validates → Auto-deploy
- **Benefit**: Faster development cycles

---

## 🔮 Future Enhancements

### Planned Features
- [ ] Terraform destroy workflow
- [ ] Multi-region deployment
- [ ] Cost estimation before deployment
- [ ] Custom OPA policies
- [ ] GitOps integration (GitHub Actions, GitLab CI)
- [ ] Slack/Teams notifications
- [ ] Infrastructure catalog/templates
- [ ] RBAC (role-based access control)
- [ ] Audit logging
- [ ] State file management (S3/Azure Blob backend)

---

## 🐛 Known Limitations

1. **Gmail OAuth**: Currently simulated, not real OAuth2 flow
2. **Terraform State**: Local backend only (no remote state)
3. **Concurrent Deployments**: Not supported (one at a time)
4. **Large Infrastructure**: Timeout limits (300s for apply)
5. **GCP Support**: SDK installed but not fully integrated
6. **Drift Auto-Remediation**: Detects but doesn't auto-fix

---

## 📚 Learning Resources

### For Users
- `README.md`: Quick start guide
- `DEPLOYMENT_GUIDE.md`: AWS/Azure examples
- `USAGE_MONITORING.md`: Monitoring features

### For Operators
- `INSTALL.md`: System requirements & setup
- `MONITORING_SETUP.md`: Prometheus/Grafana configuration

### For Developers
- `ARCHITECTURE.md`: This document
- `app.py`: Well-commented source code
- `monitoring.py`: Metrics & drift detection

---

## 🏆 Production Readiness Checklist

- [x] Multi-LLM support (OpenAI, Anthropic, Gemini)
- [x] Triple security scanner integration
- [x] Real Terraform execution
- [x] AWS credential management
- [x] Azure credential management
- [x] System status monitoring
- [x] Prometheus metrics export
- [x] Grafana dashboard
- [x] Drift detection
- [x] Session-based authentication
- [x] Generation history (last 10)
- [x] Error handling & validation
- [x] Installation documentation
- [x] Deployment guide
- [x] Architecture documentation (this file)

**Status**: ✅ **Production-Ready v3.5**

---

**Built with ❤️ for DevSecOps Teams**

**Version**: 3.5  
**Last Updated**: 2026-02-17  
**License**: MIT  
**Support**: See documentation files
