"""
InfraSage Credential Manager
Handles persistent storage of AWS and Azure credentials using standard config files.
"""

import configparser
import json
from pathlib import Path
from typing import Optional, Dict

# ==================== AWS CREDENTIALS ====================

def load_aws_credentials(profile: str = 'default') -> Optional[Dict[str, str]]:
    """
    Load AWS credentials from ~/.aws/credentials and ~/.aws/config files
    
    Args:
        profile: AWS profile name (default: 'default')
    
    Returns:
        Dict with keys: access_key, secret_key, session_token, region
        None if credentials not found
    """
    try:
        aws_dir = Path.home() / '.aws'
        creds_file = aws_dir / 'credentials'
        config_file = aws_dir / 'config'
        
        result = {
            'access_key': '',
            'secret_key': '',
            'session_token': '',
            'region': 'us-east-1'
        }
        
        # Load credentials
        if creds_file.exists():
            config = configparser.ConfigParser()
            config.read(creds_file)
            if profile in config:
                result['access_key'] = config[profile].get('aws_access_key_id', '')
                result['secret_key'] = config[profile].get('aws_secret_access_key', '')
                result['session_token'] = config[profile].get('aws_session_token', '')
        
        # Load region from config
        if config_file.exists():
            config2 = configparser.ConfigParser()
            config2.read(config_file)
            section = f'profile {profile}' if profile != 'default' else 'default'
            if section in config2:
                result['region'] = config2[section].get('region', 'us-east-1')
        
        # Return None if no credentials found
        if not result['access_key']:
            return None
            
        return result
    except Exception as e:
        print(f"Error loading AWS credentials: {e}")
        return None


def save_aws_credentials(access_key: str, secret_key: str, region: str, 
                         session_token: str = '', profile: str = 'default') -> bool:
    """
    Save AWS credentials to ~/.aws/credentials and ~/.aws/config files
    
    Args:
        access_key: AWS Access Key ID
        secret_key: AWS Secret Access Key
        region: AWS Region
        session_token: Optional session token for temporary credentials
        profile: AWS profile name (default: 'default')
    
    Returns:
        True if successful, False otherwise
    """
    try:
        aws_dir = Path.home() / '.aws'
        aws_dir.mkdir(exist_ok=True)
        
        # Save credentials file
        creds_file = aws_dir / 'credentials'
        config = configparser.ConfigParser()
        
        if creds_file.exists():
            config.read(creds_file)
        
        if profile not in config.sections():
            config.add_section(profile)
        
        config.set(profile, 'aws_access_key_id', access_key)
        config.set(profile, 'aws_secret_access_key', secret_key)
        
        if session_token:
            config.set(profile, 'aws_session_token', session_token)
        elif config.has_option(profile, 'aws_session_token'):
            config.remove_option(profile, 'aws_session_token')
        
        with open(creds_file, 'w') as f:
            config.write(f)
        
        # Save config file
        config_file = aws_dir / 'config'
        config2 = configparser.ConfigParser()
        
        if config_file.exists():
            config2.read(config_file)
        
        section = f'profile {profile}' if profile != 'default' else 'default'
        
        if section not in config2.sections():
            config2.add_section(section)
        
        config2.set(section, 'region', region)
        
        with open(config_file, 'w') as f:
            config2.write(f)
        
        return True
    except Exception as e:
        print(f"Error saving AWS credentials: {e}")
        return False


def get_aws_profiles() -> list:
    """Get list of available AWS profiles"""
    try:
        aws_dir = Path.home() / '.aws'
        creds_file = aws_dir / 'credentials'
        
        if not creds_file.exists():
            return ['default']
        
        config = configparser.ConfigParser()
        config.read(creds_file)
        
        return list(config.sections()) if config.sections() else ['default']
    except Exception:
        return ['default']


# ==================== AZURE CREDENTIALS ====================

def load_azure_credentials() -> Optional[Dict[str, str]]:
    """
    Load Azure credentials from ~/.azure/credentials.json file
    
    Returns:
        Dict with keys: subscription_id, tenant_id, client_id, client_secret
        None if credentials not found
    """
    try:
        azure_dir = Path.home() / '.azure'
        creds_file = azure_dir / 'credentials.json'
        
        if not creds_file.exists():
            return None
        
        with open(creds_file, 'r') as f:
            creds = json.load(f)
        
        # Validate required fields
        required = ['subscription_id', 'tenant_id', 'client_id', 'client_secret']
        if not all(k in creds for k in required):
            return None
        
        return creds
    except Exception as e:
        print(f"Error loading Azure credentials: {e}")
        return None


def save_azure_credentials(subscription_id: str, tenant_id: str, 
                           client_id: str, client_secret: str) -> bool:
    """
    Save Azure credentials to ~/.azure/credentials.json file
    
    Args:
        subscription_id: Azure Subscription ID
        tenant_id: Azure Tenant ID
        client_id: Service Principal Client ID
        client_secret: Service Principal Client Secret
    
    Returns:
        True if successful, False otherwise
    """
    try:
        azure_dir = Path.home() / '.azure'
        azure_dir.mkdir(exist_ok=True)
        
        creds = {
            'subscription_id': subscription_id,
            'tenant_id': tenant_id,
            'client_id': client_id,
            'client_secret': client_secret
        }
        
        creds_file = azure_dir / 'credentials.json'
        
        with open(creds_file, 'w') as f:
            json.dump(creds, f, indent=2)
        
        # Set file permissions (Windows - best effort)
        try:
            import os
            os.chmod(creds_file, 0o600)
        except Exception:
            pass  # Not critical on Windows
        
        return True
    except Exception as e:
        print(f"Error saving Azure credentials: {e}")
        return False


# ==================== UTILITY FUNCTIONS ====================

def clear_aws_credentials(profile: str = 'default') -> bool:
    """Delete AWS credentials for a specific profile"""
    try:
        aws_dir = Path.home() / '.aws'
        creds_file = aws_dir / 'credentials'
        
        if not creds_file.exists():
            return True
        
        config = configparser.ConfigParser()
        config.read(creds_file)
        
        if profile in config:
            config.remove_section(profile)
            
            with open(creds_file, 'w') as f:
                config.write(f)
        
        return True
    except Exception:
        return False


def clear_azure_credentials() -> bool:
    """Delete Azure credentials file"""
    try:
        azure_dir = Path.home() / '.azure'
        creds_file = azure_dir / 'credentials.json'
        
        if creds_file.exists():
            creds_file.unlink()
        
        return True
    except Exception:
        return False


def validate_aws_credentials(creds: Dict[str, str]) -> bool:
    """Check if AWS credentials dict has required fields"""
    if not creds:
        return False
    return bool(creds.get('access_key') and creds.get('secret_key'))


def validate_azure_credentials(creds: Dict[str, str]) -> bool:
    """Check if Azure credentials dict has required fields"""
    if not creds:
        return False
    required = ['subscription_id', 'tenant_id', 'client_id', 'client_secret']
    return all(creds.get(k) for k in required)
