# Quick Deploy Integration Instructions

## Changes Made

### 1. Created `credentials.py` Module
- AWS credential persistence (` ~/.aws/credentials` and `~/.aws/config`)
- Azure credential persistence (`~/.aws/credentials.json`)
- Profile support for AWS (default, dev, prod)
- Validation functions

### 2. Fixed Tool Detection in `app.py`
- Added `shell=True` to all subprocess calls
- Increased timeout from 5s to 10s
- Affects: Terraform, Checkov, tfsec, Terrascan

### 3. Integration Steps

#### Import credentials module (add after line 19):
```python
import credentials as cred_manager
```

#### Initialize credentials on app startup (add in main before sidebar):
```python
# Load saved credentials on startup
if 'credentials_loaded' not in st.session_state:
    # AWS
    aws_creds = cred_manager.load_aws_credentials()
    if aws_creds:
        st.session_state['aws_access_key'] = aws_creds['access_key']
        st.session_state['aws_secret_key'] = aws_creds['secret_key']
        st.session_state['aws_region'] = aws_creds['region']
        st.session_state['aws_session_token'] = aws_creds.get('session_token', '')
        st.session_state['aws_loaded_from_file'] = True
    
    # Azure
    azure_creds = cred_manager.load_azure_credentials()
    if azure_creds:
        st.session_state['azure_subscription_id'] = azure_creds['subscription_id']
        st.session_state['azure_tenant_id'] = azure_creds['tenant_id']
        st.session_state['azure_client_id'] = azure_creds['client_id']
        st.session_state['azure_client_secret'] = azure_creds['client_secret']
        st.session_state['azure_loaded_from_file'] = True
    
    st.session_state['credentials_loaded'] = True
```

#### Update AWS Save Button (replace lines 1161-1166):
```python
if st.button("💾 Save to Config", use_container_width=True):
    # Save to session state
    st.session_state['aws_access_key'] = aws_access_key
    st.session_state['aws_secret_key'] = aws_secret_key
    st.session_state['aws_region'] = aws_region
    st.session_state['aws_session_token'] = aws_session_token
    
    # Save to file
    if cred_manager.save_aws_credentials(aws_access_key, aws_secret_key, aws_region, aws_session_token):
        st.success("✅ Saved to ~/.aws/credentials!")
        st.session_state['aws_loaded_from_file'] = True
    else:
        st.error("❌ Failed to save credentials")
```

#### Update Azure Save Button (replace lines 1197-1202):
```python
if st.button("💾 Save to Config", use_container_width=True):
    # Save to session state
    st.session_state['azure_subscription_id'] = azure_subscription_id
    st.session_state['azure_tenant_id'] = azure_tenant_id
    st.session_state['azure_client_id'] = azure_client_id
    st.session_state['azure_client_secret'] = azure_client_secret
    
    # Save to file
    if cred_manager.save_azure_credentials(azure_subscription_id, azure_tenant_id, azure_client_id, azure_client_secret):
        st.success("✅ Saved to ~/.azure/credentials.json!")
        st.session_state['azure_loaded_from_file'] = True
    else:
        st.error("❌ Failed to save credentials")
```

#### Add credential status indicator (after AWS/Azure expander title):
```python
# For AWS
if st.session_state.get('aws_loaded_from_file'):
    st.caption("📁 Loaded from ~/.aws/credentials")

# For Azure  
if st.session_state.get('azure_loaded_from_file'):
    st.caption("📁 Loaded from ~/.azure/credentials.json")
```

### 4. Quick Deploy Function

Add this function after `simulate_gitops_pipeline`:

```python
def quick_deploy_workflow(prompt: str, api_key: str, model: str, provider: str, 
                          auto_scan: bool = True, auto_deploy: bool = False, 
                          min_compliance: int = 80) -> Dict:
    """
    One-click workflow: Generate → Scan → Deploy
    
    Returns dict with: code, findings, compliance, deployed, status
    """
    result = {
        'code': None,
        'findings': [],
        'compliance': 0,
        'deployed': False,
        'status': 'Started'
    }
    
    try:
        # Step 1: Generate Code
        result['status'] = 'Generating code...'
        code = generate_iac_with_api(prompt, api_key, model, provider)
        result['code'] = code
        result['status'] = f'✅ Generated ({len(code.split(chr(10)))} lines)'
        
        if auto_scan:
            # Step 2: Security Scan
            result['status'] = 'Running security scan...'
            findings = run_comprehensive_security_scan(code)
            result['findings'] = findings
            
            # Calculate compliance
            if findings:
                critical = sum(1 for f in findings if f['severity'] == 'CRITICAL')
                high = sum(1 for f in findings if f['severity'] == 'HIGH')
                total = len(findings)
                result['compliance'] = int((1 - (critical + high) / max(total, 1)) * 100)
            else:
                result['compliance'] = 100
            
            result['status'] = f'✅ Scan complete (Compliance: {result["compliance"]}%)'
            
            # Check compliance threshold
            if result['compliance'] < min_compliance:
                result['status'] = f'❌ Compliance {result["compliance"]}% < {min_compliance}%. Deployment blocked.'
                return result
        
        if auto_deploy and Config.has_terraform():
            # Step 3: Deploy
            result['status'] = 'Deploying to cloud...'
            deploy_result = execute_terraform_workflow(code)
            
            if isinstance(deploy_result, dict) and deploy_result.get('success'):
                result['deployed'] = True
                result['status'] = f'✅ Deployed! {deploy_result.get("resources_created", 0)} resources created'
            else:
                result['status'] = '❌ Deployment failed'
        
        return result
        
    except Exception as e:
        result['status'] = f'❌ Error: {str(e)}'
        return result
```

### 5. Add Quick Deploy Tab

Replace tabs section (around line 1290) with:

```python
tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "🚀 Quick Deploy",
    "💬 Chat & Generate",
    "🔒 Security Audit",
    "🔄 Pipeline & Deploy",
    "📊 Monitoring"
])

# TAB 1: Quick Deploy (NEW)
with tab1:
    st.header("⚡ One-Click Infrastructure Deployment")
    
    st.markdown("""
    **Quick Deploy** automatically:
    1. 🤖 Generates Terraform code with AI
    2. 🔒 Runs comprehensive security scan
    3. ☁️ Deploys to cloud (if safe)
    """)
    
    with st.expander("📝 Quick Deploy Examples"):
        st.code("Create a secure S3 bucket with encryption, versioning, and logging")
        st.code("Deploy a t3.medium EC2 instance with encrypted EBS and IMDSv2")
        st.code("Set up an Azure Storage Account with HTTPS-only and soft delete")
    
    quick_prompt = st.text_area(
        "Describe your infrastructure:",
        placeholder="Example: Create a secure S3 bucket with all AWS best practices...",
        height=120,
        key="quick_prompt"
    )
    
    col1, col2, col3 = st.columns(3)
    with col1:
        quick_auto_scan = st.checkbox("🔒 Run security scan", value=True)
    with col2:
        quick_auto_deploy = st.checkbox("☁️ Auto-deploy if safe", value=False)
    with col3:
        quick_min_compliance = st.slider("Min compliance %", 50, 100, 80)
    
    if st.button("🚀 Quick Deploy", type="primary", use_container_width=True):
        if not quick_prompt:
            st.warning("Please describe your infrastructure")
        else:
            # Create progress indicators
            progress_bar = st.progress(0)
            status_text = st.empty()
            metrics_cols = st.columns(4)
            
            with metrics_cols[0]:
                step_metric = st.metric("Step", "1/4")
            with metrics_cols[1]:
                code_metric = st.metric("Code Lines", "0")
            with metrics_cols[2]:
                compliance_metric = st.metric("Compliance", "-%")
            with metrics_cols[3]:
                deploy_metric = st.metric("Status", "Starting")
            
            # Execute workflow
            progress_bar.progress(0.2)
            status_text.text("🤖 Generating infrastructure code...")
            
            result = quick_deploy_workflow(
                quick_prompt,
                api_key if api_key else "",
                selected_model,
                provider_map.get(api_provider, "template"),
                auto_scan=quick_auto_scan,
                auto_deploy=quick_auto_deploy and use_real_terraform,
                min_compliance=quick_min_compliance
            )
            
            # Update metrics
            if result['code']:
                code_metric.metric("Code Lines", len(result['code'].split('\n')))
                progress_bar.progress(0.4)
            
            if result['findings']:
                compliance_metric.metric("Compliance", f"{result['compliance']}%")
                progress_bar.progress(0.7)
            
            if result['deployed']:
                deploy_metric.metric("Status", "✅ Deployed")
                progress_bar.progress(1.0)
            elif result['compliance'] < quick_min_compliance:
                deploy_metric.metric("Status", "🔒 Blocked")
                progress_bar.progress(0.75)
            
            status_text.text(result['status'])
            
            # Show generated code
            if result['code']:
                with st.expander("📄 Generated Code", expanded=True):
                    st.code(result['code'], language="hcl")
                
                # Save to history
                save_generation(quick_prompt, result['code'])
                st.session_state['terraform_code'] = result['code']
            
            # Show findings
            if result['findings']:
                with st.expander(f"🔒 Security Findings ({len(result['findings'])} issues)", expanded=True):
                    for finding in result['findings'][:5]:  # Show first 5
                        severity_color = {
                            'CRITICAL': '🔴',
                            'HIGH': '🟠',
                            'MEDIUM': '🟡',
                            'LOW': '🟢'
                        }.get(finding['severity'], 'ℹ️')
                        st.write(f"{severity_color} **{finding['rule_id']}**: {finding['description']}")
```

## Testing Quick Deploy

1. **Start app**: `streamlit run app.py`
2. **Login**: test/test123
3. **Configure cloud** in sidebar:
   - Select AWS or Azure
   - Enter credentials
   - Click "Save to Config"
   - Click "Test" to verify
4. **Go to "Quick Deploy" tab**
5. **Enter prompt**: "Create a secure S3 bucket"
6. **Enable options**:
   - ☑ Run security scan
   - ☐ Auto-deploy if safe (for testing)
7. **Click "Quick Deploy"**
8. **Review**:
   - Code generated
   - Security scan results
   - Compliance score
9. **If compliance good**, manually deploy in "Pipeline & Deploy" tab

## Benefits

✅ **Persistent Credentials**: No re-entry after restart
✅ **Auto-Detection**: Credentials loaded on app start
✅ **Standard Files**: Uses AWS/Azure config conventions
✅ **Quick Workflow**: 1-click generate + scan + deploy
✅ **Safety Gates**: Compliance threshold before deployment
✅ **Live Feedback**: Progress bar and real-time status

## Next Steps

1. Test credential persistence (restart app, creds still there)
2. Test Quick Deploy workflow
3. Add more regions to AWS dropdown if needed
4. Consider adding GCP support
5. Add deployment history tracking
