import subprocess
import json
import os
import tempfile
from typing import List, Dict, Any, Optional

class OPAEngine:
    """
    Engine for running Open Policy Agent (OPA) scans on Terraform code.
    """
    
    @staticmethod
    def is_installed() -> bool:
        """Check if OPA binary is available"""
        try:
            subprocess.run(["opa", "version"], capture_output=True, timeout=5, shell=True)
            return True
        except (OSError, subprocess.SubprocessError):
            return False

    @staticmethod
    def get_version() -> str:
        """Get OPA version"""
        try:
            result = subprocess.run(["opa", "version"], capture_output=True, timeout=5, text=True, shell=True)
            if result.returncode == 0:
                # Output resembles: "Version: 0.55.0"
                lines = result.stdout.split('\n')
                for line in lines:
                    if "Version:" in line:
                        return line.split(':')[1].strip()
            return "Unknown"
        except Exception:
            return "Unknown"

    @staticmethod
    def run_policy_check(terraform_json_plan: Dict[str, Any], policy_content: str) -> List[Dict[str, Any]]:
        """
        Run OPA policy against a Terraform plan (JSON format).
        """
        if not OPAEngine.is_installed():
            return [{"severity": "HIGH", "description": "OPA not installed. Policy check skipped.", "rule_id": "OPA-MISSING", "tool": "OPA", "resource": "System"}]

        violations = []
        
        with tempfile.TemporaryDirectory() as temp_dir:
            plan_file = os.path.join(temp_dir, "plan.json")
            with open(plan_file, 'w') as f:
                json.dump(terraform_json_plan, f)
            
            rego_file = os.path.join(temp_dir, "policy.rego")
            with open(rego_file, 'w') as f:
                f.write(policy_content)
            
            try:
                # Command: opa eval -i plan.json -d policy.rego "data.terraform.deny"
                cmd = ["opa", "eval", "-i", "plan.json", "-d", "policy.rego", "data.terraform.deny", "--format", "json"]
                result = subprocess.run(
                    cmd, 
                    cwd=temp_dir,
                    capture_output=True, 
                    text=True, 
                    timeout=10, 
                    shell=True
                )
                
                if result.returncode == 0:
                    output = json.loads(result.stdout)
                    if "result" in output:
                        for res in output["result"]:
                            if "expressions" in res:
                                for expr in res["expressions"]:
                                    if "value" in expr and isinstance(expr["value"], list):
                                        for msg in expr["value"]:
                                            violations.append({
                                                "severity": "CRITICAL",
                                                "description": msg,
                                                "rule_id": "OPA-GOV-DENY",
                                                "tool": "OPA",
                                                "resource": "Policy Engine"
                                            })
            except Exception as e:
                violations.append({
                     "severity": "MEDIUM",
                     "description": f"Governance Engine Error: {str(e)}",
                     "rule_id": "OPA-ERR",
                     "tool": "OPA"
                 })
                 
        return violations

    @staticmethod
    def get_enterprise_policy() -> str:
        """Return a production-grade Rego policy suite"""
        return """
package terraform

import input as tfplan

# Deny if any public accessibility is detected
deny[msg] {
    resource := tfplan.resource_changes[_]
    resource.change.after.ingress[_].cidr_blocks[_] == "0.0.0.0/0"
    msg := sprintf("GOVERNANCE EXCEPTION: Resource '%s' allows unrestricted ingress (0.0.0.0/0)", [resource.name])
}

# Enforce Encryption for Storage
deny[msg] {
    resource := tfplan.resource_changes[_]
    resource.type == "aws_s3_bucket"
    not resource.change.after.server_side_encryption_configuration
    msg := sprintf("GOVERNANCE EXCEPTION: S3 Bucket '%s' must have encryption enabled", [resource.name])
}

# Enforce Versioning
deny[msg] {
    resource := tfplan.resource_changes[_]
    resource.type == "aws_s3_bucket"
    not resource.change.after.versioning
    msg := sprintf("GOVERNANCE EXCEPTION: S3 Bucket '%s' lacks versioning configuration", [resource.name])
}
"""
