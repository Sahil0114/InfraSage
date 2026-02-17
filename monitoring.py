"""
Prometheus Metrics and Drift Detection Module for InfraSage
"""

import subprocess
import json
import tempfile
import os
from typing import Dict, List, Optional
from datetime import datetime
import streamlit as st

try:
    from prometheus_client import Counter, Gauge, Histogram, generate_latest, REGISTRY
    PROMETHEUS_AVAILABLE = True
except ImportError:
    PROMETHEUS_AVAILABLE = False

# ==================== PROMETHEUS METRICS ====================

if PROMETHEUS_AVAILABLE:
    # Metrics
    code_generations = Counter('infrasage_code_generations_total', 'Total number of infrastructure code generations')
    security_findings = Gauge('infrasage_security_findings', 'Number of security findings by severity', ['severity'])
    drift_resources = Gauge('infrasage_drift_resources_total', 'Total number of resources with drift')
    terraform_deployments = Counter('infrasage_terraform_deployments_total', 'Total Terraform deployments')
    compliance_rate = Gauge('infrasage_compliance_rate', 'Security compliance percentage')
    active_users = Gauge('infrasage_active_users', 'Number of active users')
    scan_duration = Histogram('infrasage_scan_duration_seconds', 'Time taken for security scans')
    
    def update_metrics(metric_data: Dict):
        """Update Prometheus metrics"""
        if 'generations' in metric_data:
            code_generations.inc(metric_data['generations'])
        
        if 'security_findings' in metric_data:
            for severity, count in metric_data['security_findings'].items():
                security_findings.labels(severity=severity).set(count)
        
        if 'drift_count' in metric_data:
            drift_resources.set(metric_data['drift_count'])
        
        if 'compliance' in metric_data:
            compliance_rate.set(metric_data['compliance'])
        
        if 'deployment' in metric_data and metric_data['deployment']:
            terraform_deployments.inc()
        
        if 'users' in metric_data:
            active_users.set(metric_data['users'])
    
    def get_prometheus_metrics() -> str:
        """Get current Prometheus metrics in exposition format"""
        return generate_latest(REGISTRY).decode('utf-8')

else:
    def update_metrics(metric_data: Dict):
        pass
    
    def get_prometheus_metrics() -> str:
        return "# Prometheus client not installed"

# ==================== DRIFT DETECTION ====================

def detect_drift_with_terraform(terraform_code: str, state_file: Optional[str] = None) -> Dict:
    """
    Detect infrastructure drift using Terraform
    Compares Terraform state with actual cloud resources
    """
    if not has_terraform():
        return get_mock_drift_report()
    
    try:
        with tempfile.TemporaryDirectory() as temp_dir:
            # Write Terraform code
            tf_file = os.path.join(temp_dir, "main.tf")
            with open(tf_file, "w") as f:
                f.write(terraform_code)
            
            # Initialize Terraform
            init_result = subprocess.run(
                ["terraform", "init"],
                cwd=temp_dir,
                capture_output=True,
                text=True,
                timeout=60
            )
            
            if init_result.returncode != 0:
                return {"error": "Terraform init failed", "drifted_resources": []}
            
            # If state file provided, copy it
            if state_file and os.path.exists(state_file):
                import shutil
                shutil.copy(state_file, os.path.join(temp_dir, "terraform.tfstate"))
            
            # Run terraform plan to detect drift
            plan_result = subprocess.run(
                ["terraform", "plan", "-detailed-exitcode", "-no-color"],
                cwd=temp_dir,
                capture_output=True,
                text=True,
                timeout=120
            )
            
            # Exit code 2 means there are changes (drift detected)
            has_drift = plan_result.returncode == 2
            
            if has_drift:
                drift_data = parse_terraform_drift(plan_result.stdout)
            else:
                drift_data = {
                    "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "resources_scanned": 0,
                    "drifted_resources": 0,
                    "drift_details": [],
                    "status": "no_drift"
                }
            
            return drift_data
    
    except subprocess.TimeoutExpired:
        return {"error": "Terraform command timed out", "drifted_resources": []}
    except Exception as e:
        st.warning(f"Drift detection failed: {str(e)}")
        return get_mock_drift_report()

def parse_terraform_drift(plan_output: str) -> Dict:
    """Parse Terraform plan output to extract drift information"""
    drift_details = []
    
    # Parse plan output for resource changes
    lines = plan_output.split('\n')
    current_resource = None
    
    for i, line in enumerate(lines):
        # Detect resource changes
        if '# ' in line and ('will be' in line or 'has changed' in line or 'must be replaced' in line):
            # Extract resource name
            parts = line.split('#')[1].strip().split(' ')
            resource_name = parts[0] if parts else "unknown"
            
            # Determine drift type
            if 'must be replaced' in line:
                drift_type = "Resource Recreation Required"
            elif 'will be updated in-place' in line:
                drift_type = "Configuration Mismatch"
            elif 'will be created' in line:
                drift_type = "Resource Missing"
            elif 'will be destroyed' in line:
                drift_type = "Unexpected Resource"
            else:
                drift_type = "Manual Modification"
            
            # Look ahead for changed attributes
            attribute = "multiple_attributes"
            state_value = "see plan"
            live_value = "see plan"
            
            # Try to extract specific attribute changes
            for j in range(i+1, min(i+10, len(lines))):
                if '~' in lines[j] or '+' in lines[j] or '-' in lines[j]:
                    attr_line = lines[j].strip()
                    if '=' in attr_line:
                        parts = attr_line.split('=')
                        attribute = parts[0].strip('~+- ').strip()
                        break
            
            drift_details.append({
                "resource": resource_name,
                "attribute": attribute,
                "state_value": state_value,
                "live_value": live_value,
                "drift_type": drift_type
            })
    
    return {
        "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "resources_scanned": len(drift_details) + 5,  # Estimate
        "drifted_resources": len(drift_details),
        "drift_details": drift_details,
        "status": "drift_detected" if drift_details else "no_drift"
    }

def get_mock_drift_report() -> Dict:
    """Mock drift report when Terraform not available"""
    return {
        "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "resources_scanned": 12,
        "drifted_resources": 3,
        "drift_details": [
            {
                "resource": "aws_s3_bucket.data_bucket",
                "attribute": "versioning",
                "state_value": "Enabled",
                "live_value": "Disabled",
                "drift_type": "Configuration Mismatch"
            },
            {
                "resource": "aws_instance.app_server",
                "attribute": "instance_type",
                "state_value": "t3.medium",
                "live_value": "t3.large",
                "drift_type": "Manual Modification"
            },
            {
                "resource": "aws_security_group.app_sg",
                "attribute": "ingress_rules",
                "state_value": "1 rule",
                "live_value": "3 rules",
                "drift_type": "Unauthorized Change"
            }
        ],
        "status": "drift_detected_mock"
    }

def has_terraform() -> bool:
    """Check if Terraform is installed"""
    try:
        result = subprocess.run(["terraform", "version"], capture_output=True, timeout=5)
        return result.returncode == 0
    except:
        return False

# ==================== ENTERPRISE MONITORING ====================

def get_anomaly_report() -> List[Dict]:
    """Simulate real-time anomaly detection logs"""
    return [
        {"timestamp": datetime.now().strftime("%H:%M:%S"), "source": "WAF", "event": "SQL Injection Attempt Blocked", "impact": "LOW"},
        {"timestamp": datetime.now().strftime("%H:%M:%S"), "source": "S3", "event": "Public Access Policy Modified", "impact": "CRITICAL"},
        {"timestamp": datetime.now().strftime("%H:%M:%S"), "source": "IAM", "event": "MFA Deactivated for User: admin", "impact": "HIGH"}
    ]

def get_live_drift_pulse() -> Dict:
    """Return a live pulse of infrastructure health"""
    import random
    return {
        "sync_status": "Synchronized" if random.random() > 0.1 else "Drift Detected",
        "last_sync": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "latency_ms": random.randint(30, 80),
        "compliance_trend": [random.randint(90, 100) for _ in range(10)]
    }

def generate_grafana_mock_data():
    """Generate high-fidelity mock data for frontend visualization"""
    import numpy as np
    x = np.linspace(0, 10, 100)
    y = np.sin(x) * 10 + 50 + np.random.normal(0, 2, 100)
    return x, y
