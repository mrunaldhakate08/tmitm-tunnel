import os
import sys
import re

# Define the environment mappings
env_values = {
    'prod': 'proxy.miniorange.com',
    'staging': 'testproxy.miniorange.net',
    'local': 'local.miniorange.com'
}

# Define port mappings for local environment
port_mapping = {
    '443': '4343',
    '4343': '443'
}

def replace_env_values(folder_path, target_env):
    # Check if target_env is valid
    if target_env not in env_values:
        print(f"Error: Unknown environment '{target_env}'. Please use 'prod', 'staging', or 'local'.")
        return
    
    # Get the target value from env_values
    target_value = env_values[target_env]
    
    # Get the target port from port_mapping
    target_port = port_mapping['4343'] if target_env == 'local' else port_mapping['443']
    
    # Iterate over files in the folder
    for root, _, files in os.walk(folder_path):
        for file_name in files:
            file_path = os.path.join(root, file_name)
            # Read file content in binary mode
            with open(file_path, 'rb') as f:
                file_content = f.read()
            
            # Decode content assuming UTF-8; replace with your file's encoding if different
            try:
                file_content = file_content.decode('utf-8')
            except UnicodeDecodeError:
                print(f"Warning: Skipping file {file_path} - Unable to decode as UTF-8")
                continue  # Skip this file if decoding fails
            
            # Replace environment values
            for env, value in env_values.items():
                if env != target_env:
                    file_content = file_content.replace(value, target_value)
            
            # Replace port numbers based on target_env
            if target_env == 'local':
                file_content = file_content.replace(f':443', f':4343')
            else:
                file_content = file_content.replace(f':4343', f':443')
            
            # Encode content back to bytes
            file_content = file_content.encode('utf-8')
            
            # Write updated content back to the file in binary mode
            with open(file_path, 'wb') as f:
                f.write(file_content)
            
            print(f"Processed file: {file_path}")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python script.py <folder_path> <environment>")
        sys.exit(1)
    
    folder_path = "casb-extension"
    target_env = sys.argv[1]
    
    replace_env_values(folder_path, target_env)
