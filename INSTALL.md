# InfraSage Pro - Installation & Setup Guide

## Quick Installation Script (Windows PowerShell)

### Step 1: Install Python Dependencies
```powershell
cd C:\Users\SAHIL\Desktop\InfraSage
pip install -r requirements.txt
```

### Step 2: Install Checkov (Python-based scanner)
```powershell
pip install checkov
```

### Step 3: Install tfsec (Windows)

**Option A: Using Chocolatey**
```powershell
choco install tfsec
```

**Option B: Manual Installation**
1. Download from: https://github.com/aquasecurity/tfsec/releases
2. Extract `tfsec.exe` to a folder (e.g., `C:\tools\tfsec\`)
3. Add to PATH:
```powershell
$env:Path += ";C:\tools\tfsec"
[Environment]::SetEnvironmentVariable("Path", $env:Path, [System.EnvironmentVariableTarget]::User)
```

### Step 4: Install Terrascan (Windows)

**Manual Installation:**
1. Download from: https://github.com/tenable/terrascan/releases
2. Extract `terrascan.exe` to a folder (e.g., `C:\tools\terrascan\`)
3. Add to PATH:
```powershell
$env:Path += ";C:\tools\terrascan"
[Environment]::SetEnvironmentVariable("Path", $env:Path, [System.EnvironmentVariableTarget]::User)
```

### Step 5: Install Terraform (Optional - for real deployments)

**Option A: Using Chocolatey**
```powershell
choco install terraform
```

**Option B: Manual Installation**
1. Download from: https://www.terraform.io/downloads
2. Extract to: `C:\tools\terraform\`
3. Add to PATH

### Step 6: Configure Environment Variables

```powershell
# Copy example file
copy .env.example .env

# Edit .env with your preferred editor
notepad .env

# Load environment variables into current session
Get-Content .env | ForEach-Object {
    if ($_ -match '^([^=]+)=(.*)$') {
        [Environment]::SetEnvironmentVariable($matches[1], $matches[2], "Process")
    }
}
```

### Step 7: Verify Installation

```powershell
# Check Python packages
pip list | Select-String -Pattern "streamlit|checkov|openai|anthropic"

# Check CLI tools
terraform version
checkov --version
tfsec --version
terrascan version
```

### Step 8: Run InfraSage

```powershell
streamlit run app.py
```

## Environment Variables

Edit `.env` file with your credentials:

```bash
# === LLM API Keys ===
OPENAI_API_KEY=sk-your-openai-key-here
ANTHROPIC_API_KEY=sk-ant-your-anthropic-key-here

# === AWS Credentials ===
AWS_ACCESS_KEY_ID=AKIAXXXXXXXXXXXXXXXX
AWS_SECRET_ACCESS_KEY=your-secret-key-here
AWS_DEFAULT_REGION=us-east-1

# === Azure Credentials (Optional) ===
AZURE_SUBSCRIPTION_ID=your-sub-id
AZURE_TENANT_ID=your-tenant-id
AZURE_CLIENT_ID=your-client-id
AZURE_CLIENT_SECRET=your-secret

# === GCP Credentials (Optional) ===
GOOGLE_APPLICATION_CREDENTIALS=C:\path\to\service-account.json
GCP_PROJECT_ID=your-project-id
```

## Minimum Setup (Demo Mode)

If you just want to test without API keys:

1. Install Python dependencies: `pip install -r requirements.txt`
2. Install Checkov: `pip install checkov`
3. Run: `streamlit run app.py`
4. Select "Template (No API)" mode in the app

## Full Production Setup

For complete functionality:

1. ✅ All Python dependencies
2. ✅ Checkov + tfsec + Terrascan
3. ✅ Terraform CLI
4. ✅ OpenAI or Anthropic API key
5. ✅ Cloud provider credentials (AWS/Azure/GCP)

## Verification Checklist

After installation, verify in the app sidebar:

- [ ] Terraform: ✅ Online
- [ ] Checkov: ✅ Ready
- [ ] tfsec: ✅ Ready
- [ ] Terrascan: ✅ Ready

If any show "❌ Not Installed", follow the relevant installation step above.

## Troubleshooting

### Issue: "streamlit: command not found"
```powershell
pip install --upgrade streamlit
# Restart terminal
```

### Issue: "Checkov not found"
```powershell
pip install checkov
checkov --version  # Verify
```

### Issue: "tfsec not found"
- Ensure binary is in PATH
- Verify: `where.exe tfsec`

### Issue: Environment variables not loading
```powershell
# Set manually for current session
$env:OPENAI_API_KEY = "sk-your-key"
$env:AWS_ACCESS_KEY_ID = "AKIA..."
```

## Quick Start Commands

```powershell
# Full setup
pip install -r requirements.txt
pip install checkov
streamlit run app.py

# Login: test / test123
```

That's it! 🚀
