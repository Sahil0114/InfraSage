# 🛡️ InfraSage Pro: Production-Ready AI DevSecOps Platform

Transform natural language into production-ready infrastructure with AI-powered code generation, comprehensive security scanning, and real cloud deployment capabilities.

## 🚀 Features

### ✅ Production-Ready Capabilities

#### 1. **Real LLM Integration**
- OpenAI API (GPT-3.5, GPT-4, GPT-4-Turbo)
- Anthropic Claude API (Sonnet, Opus)
- Intelligent fallback to template-based generation

#### 2. **Comprehensive Security Scanning**
- **Checkov**: Policy-as-code scanner
- **tfsec**: Static analysis for Terraform
- **Terrascan**: Multi-cloud security scanner
- Aggregated results from all tools
- Severity-based prioritization (CRITICAL/HIGH/MEDIUM/LOW)

#### 3. **Real Terraform Execution**
- Actual infrastructure deployment
- `terraform init`, `plan`, and `apply`
- Cloud provider authentication
- State management

#### 4. **Multi-Cloud Support**
- AWS (with boto3)
- Azure (with azure-identity)
- GCP (with google-cloud-storage)

## 📦 Installation

### Prerequisites
- Python 3.8+
- pip package manager
- (Optional) Terraform CLI for real deployments
- (Optional) Security scanners: Checkov, tfsec, Terrascan

### Step 1: Install Python Dependencies

```bash
cd C:\Users\SAHIL\Desktop\InfraSage
pip install -r requirements.txt
```

### Step 2: Install Security Scanners

#### Checkov (Python-based)
```bash
pip install checkov
```

#### tfsec (Download binary)
**Windows:**
```powershell
# Download from GitHub releases
# https://github.com/aquasecurity/tfsec/releases
# Extract and add to PATH
```

Or use Chocolatey:
```powershell
choco install tfsec
```

#### Terrascan (Download binary)
**Windows:**
```powershell
# Download from GitHub releases
# https://github.com/tenable/terrascan/releases
# Extract and add to PATH
```

### Step 3: Install Terraform (For Real Deployments)

**Windows:**
```powershell
choco install terraform
```

Or download from: https://www.terraform.io/downloads

### Step 4: Configure Environment Variables

1. Copy the example environment file:
```bash
copy .env.example .env
```

2. Edit `.env` and add your API keys:
```bash
# LLM API Keys
OPENAI_API_KEY=sk-your-key-here
ANTHROPIC_API_KEY=your-key-here

# Cloud Provider Credentials
AWS_ACCESS_KEY_ID=your-aws-key
AWS_SECRET_ACCESS_KEY=your-aws-secret
AWS_DEFAULT_REGION=us-east-1
```

3. Load environment variables (Windows PowerShell):
```powershell
Get-Content .env | ForEach-Object {
    if ($_ -match '^([^=]+)=(.*)$') {
        [Environment]::SetEnvironmentVariable($matches[1], $matches[2], "Process")
    }
}
```

## 🎯 Quick Start

### Run the Application

```bash
streamlit run app.py
```

The app opens at: **http://localhost:8501**

### Login

- **Username:** `test`
- **Password:** `test123`

Or click "Demo Login" or "Continue with Gmail"

## 🔧 Configuration Options

### API Providers

#### OpenAI
1. Select "OpenAI" in the sidebar
2. Enter your OpenAI API key
3. Choose model: gpt-3.5-turbo, gpt-4, or gpt-4-turbo-preview

#### Anthropic Claude
1. Select "Anthropic" in the sidebar
2. Enter your Anthropic API key
3. Choose model: claude-3-sonnet or claude-3-opus

#### Template Mode (No API)
- No API key required
- Uses pre-built templates
- Good for testing/demo

### Deployment Modes

#### Simulation Mode (Default)
- Safe for testing
- No real cloud resources created
- Shows expected Terraform output

#### Real Terraform Mode
1. Enable "Enable Real Terraform" checkbox
2. Ensure Terraform CLI is installed
3. Configure cloud provider credentials
4. **WARNING:** Creates actual cloud resources (may incur costs!)

## 📖 Usage Guide

### Workflow Overview

1. **Generate** → Enter natural language prompt
2. **Scan** → Run comprehensive security analysis
3. **Review** → Check findings across all scanners
4. **Deploy** → Execute Terraform pipeline (optional)
5. **Monitor** → View infrastructure metrics

### Example: Creating Secure S3 Bucket

#### Step 1: Generate Code
```
Prompt: Create an S3 bucket with encryption, versioning, 
        logging, and public access blocking enabled
```

Click "🚀 Generate Infrastructure Code"

#### Step 2: Security Scan
- Go to "Security Audit" tab
- Select the generation from dropdown
- Click "Run Comprehensive Security Scan"

**Expected Results:**
- Checkov: 12 checks
- tfsec: 8 checks
- Terrascan: 15 checks
- Combined findings with severity levels

#### Step 3: Review Findings
- Filter by severity (CRITICAL → LOW)
- Review each scanner's recommendations
- Fix issues by regenerating with more specific prompts

#### Step 4: Deploy (Optional)
- Go to "Pipeline & Deploy" tab
- Select code to deploy
- Enable "Real Terraform" (if deploying to cloud)
- Click "Execute Pipeline"
- Confirm apply when prompted

## 🔒 Security Scanner Details

### Checkov
- **Focus:** Policy-as-code compliance
- **Strengths:** AWS/Azure/GCP best practices
- **Output:** JSON with detailed remediation

### tfsec
- **Focus:** Static code analysis
- **Strengths:** Fast, comprehensive rule set
- **Output:** Severity-based findings

### Terrascan
- **Focus:** Multi-cloud compliance
- **Strengths:** OPA policy support
- **Output:** Violation details with line numbers

## ☁️ Cloud Provider Setup

### AWS Configuration

```bash
# Set environment variables
export AWS_ACCESS_KEY_ID="your-key"
export AWS_SECRET_ACCESS_KEY="your-secret"
export AWS_DEFAULT_REGION="us-east-1"
```

Or use AWS CLI:
```bash
aws configure
```

### Azure Configuration

```bash
# Set environment variables
export AZURE_SUBSCRIPTION_ID="your-sub-id"
export AZURE_TENANT_ID="your-tenant-id"
export AZURE_CLIENT_ID="your-client-id"
export AZURE_CLIENT_SECRET="your-secret"
```

### GCP Configuration

```bash
# Download service account JSON
# Set path to credentials
export GOOGLE_APPLICATION_CREDENTIALS="/path/to/service-account.json"
export GCP_PROJECT_ID="your-project-id"
```

## 🛠️ Troubleshooting

### API Issues

**Problem:** "API Error: Authentication failed"
- **Solution:** Verify API key in `.env` file
- Check key has not expired
- Ensure environment variables are loaded

### Scanner Issues

**Problem:** "Checkov not found"
- **Solution:** Install via `pip install checkov`
- Verify with: `checkov --version`

**Problem:** "tfsec not found"
- **Solution:** Download binary and add to PATH
- Or install via package manager

### Terraform Issues

**Problem:** "Terraform not installed"
- **Solution:** Install Terraform CLI
- Verify: `terraform version`

**Problem:** "Terraform init failed"
- **Solution:** Check cloud provider credentials
- Ensure AWS/Azure/GCP access is configured

## 📊 System Status Indicators

The sidebar shows real-time status:

- **✅ Online/Ready**: Tool installed and working
- **❌ Not Installed**: Tool needs installation

### Minimum Requirements for Full Functionality

- ✅ Python 3.8+
- ✅ Streamlit
- ✅ At least one LLM API key OR template mode
- ✅ At least one security scanner
- ✅ (Optional) Terraform CLI for deployments

## 🎓 Best Practices

### Security
1. **Never commit `.env` file** to version control
2. Use **read-only** cloud credentials for scanning
3. Review **all findings** before deployment
4. Test in **simulation mode** first

### Cost Management
1. Use **simulation mode** for testing
2. Only enable **real Terraform** when ready to deploy
3. Always run `terraform plan` before `apply`
4. Set up **cost alerts** in cloud provider console

### Code Quality
1. Run **all three scanners** for comprehensive coverage
2. Fix **CRITICAL** and **HIGH** severity issues first
3. Use **descriptive prompts** for better code generation
4. **Iterate** on prompts based on scan results

## 🔄 Version History

- **v3.0 (Production)**: Real APIs, multi-scanner, Terraform execution
- **v2.0 (Enhanced)**: Authentication, generation history
- **v1.0 (Prototype)**: Basic demo with mock data

## 📞 Support

### Installation Issues
- Check Python version: `python --version`
- Verify pip: `pip --version`
- Update pip: `pip install --upgrade pip`

### Scanner Installation
- **Checkov docs**: https://www.checkov.io/
- **tfsec docs**: https://aquasecurity.github.io/tfsec/
- **Terrascan docs**: https://runterrascan.io/

### Terraform Resources
- **Terraform docs**: https://www.terraform.io/docs
- **AWS provider**: https://registry.terraform.io/providers/hashicorp/aws/
- **Azure provider**: https://registry.terraform.io/providers/hashicorp/azurerm/

## ⚠️ Important Notes

### Production Deployment
- **Review all code** before deploying
- Use **version control** for Terraform state
- Implement **proper backup strategies**
- Follow your organization's **compliance requirements**

### API Costs
- OpenAI charges per token
- Claude has similar pricing
- Monitor usage in provider dashboards

### Cloud Costs
- **Real deployments create billable resources**
- Always clean up test resources
- Use Terraform `destroy` when done testing

---

**Ready to revolutionize your infrastructure management!** 🚀

For issues or questions, refer to the inline documentation in `app.py`.
