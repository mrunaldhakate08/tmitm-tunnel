#!/bin/bash

# Set the base URL for the logging service
BASE_URL="http://localhost:8004"

# Define applications and their configurations
declare -A APPLICATIONS=(
    ["ShopifyPlus"]="Enabled EnableAll SamlDebugLog CookieDebugLog RestrictionDebugLog CasbDebugLog SsoDebugLog MultiStaffDebugLog ResponseDebugLog RequestDebugLog EncryptionDebugLog DecryptionDebugLog JwtDebugLog MongoDebugLog ProxyDebugLog"
    ["ShopifyNonPlus"]="Enabled EnableAll SamlDebugLog CookieDebugLog RestrictionDebugLog CasbDebugLog SsoDebugLog MultiStaffDebugLog ResponseDebugLog RequestDebugLog EncryptionDebugLog DecryptionDebugLog JwtDebugLog MongoDebugLog ProxyDebugLog"
    ["Google"]="Enabled EnableAll SamlDebugLog CookieDebugLog RestrictionDebugLog CasbDebugLog SsoDebugLog MultiStaffDebugLog ResponseDebugLog RequestDebugLog EncryptionDebugLog DecryptionDebugLog JwtDebugLog MongoDebugLog ProxyDebugLog"
    ["Office365"]="Enabled EnableAll SamlDebugLog CookieDebugLog RestrictionDebugLog CasbDebugLog SsoDebugLog MultiStaffDebugLog ResponseDebugLog RequestDebugLog EncryptionDebugLog DecryptionDebugLog JwtDebugLog MongoDebugLog ProxyDebugLog"
    ["Atlassian"]="Enabled EnableAll SamlDebugLog CookieDebugLog RestrictionDebugLog CasbDebugLog SsoDebugLog MultiStaffDebugLog ResponseDebugLog RequestDebugLog EncryptionDebugLog DecryptionDebugLog JwtDebugLog MongoDebugLog ProxyDebugLog"
    ["Github"]="Enabled EnableAll SamlDebugLog CookieDebugLog RestrictionDebugLog CasbDebugLog SsoDebugLog MultiStaffDebugLog ResponseDebugLog RequestDebugLog EncryptionDebugLog DecryptionDebugLog JwtDebugLog MongoDebugLog ProxyDebugLog"
    ["Slack"]="Enabled EnableAll SamlDebugLog CookieDebugLog RestrictionDebugLog CasbDebugLog SsoDebugLog MultiStaffDebugLog ResponseDebugLog RequestDebugLog EncryptionDebugLog DecryptionDebugLog JwtDebugLog MongoDebugLog ProxyDebugLog"
    ["Figma"]="Enabled EnableAll SamlDebugLog CookieDebugLog RestrictionDebugLog CasbDebugLog SsoDebugLog MultiStaffDebugLog ResponseDebugLog RequestDebugLog EncryptionDebugLog DecryptionDebugLog JwtDebugLog MongoDebugLog ProxyDebugLog"
    ["Zoho"]="Enabled EnableAll SamlDebugLog CookieDebugLog RestrictionDebugLog CasbDebugLog SsoDebugLog MultiStaffDebugLog ResponseDebugLog RequestDebugLog EncryptionDebugLog DecryptionDebugLog JwtDebugLog MongoDebugLog ProxyDebugLog"
)

function fetch_logging_config {
    # Fetch the current logging configuration
    loggingConfigJSON=$(curl -s -X GET "$BASE_URL/api/logging")

    # Check if the request succeeded
    if [[ -z "$loggingConfigJSON" || "$loggingConfigJSON" == "404 Not Found" ]]; then
        echo "Error: Unable to retrieve logging configuration from $BASE_URL/api/logging"
        exit 1
    fi
}

function parse_json {
    # Use Python to extract values from JSON and convert booleans to strings
    python3 -c "
import json, sys
data = json.load(sys.stdin)
value = data$1
if isinstance(value, bool):
    print(str(value).lower())
else:
    print(value)
" <<< "$loggingConfigJSON"
}

function enable_debug_log {
    # Extract EnableDebugLog value
    enable_debug_value=$(parse_json '["EnableDebugLog"]')

    if [[ "$enable_debug_value" == "null" ]]; then
        echo "Error: EnableDebugLog key not found in the logging configuration."
        exit 1
    fi

    if [[ "$enable_debug_value" != "true" && "$enable_debug_value" != "false" ]]; then
        echo "Error: Invalid value for EnableDebugLog: $enable_debug_value"
        exit 1
    fi

    if [[ "$enable_debug_value" == "false" ]]; then
        echo "EnableDebugLog is currently set to false. You must enable it before configuring application logs."
        read -p "Do you want to enable EnableDebugLog? (y/n): " enable_choice
        if [[ "$enable_choice" == "y" ]]; then
            json_data="{\"key\": \"EnableDebugLog\", \"value\": \"true\"}"
            response=$(curl -s -X POST "$BASE_URL/update-logging" -H "Content-Type: application/json" -d "$json_data")

            if [[ "$response" == *"Successfully updated"* ]]; then
                echo "EnableDebugLog has been set to true."
            else
                echo "Failed to update EnableDebugLog. Server response: $response"
            fi
        else
            echo "EnableDebugLog must be enabled to configure application logging. Exiting."
            exit 1
        fi
    else
        echo "EnableDebugLog is already enabled."
    fi
}

function select_application {
    echo "Select an application from the options below:"
    select app in "${!APPLICATIONS[@]}"; do
        if [[ -n $app ]]; then
            echo "You selected: $app"
            break
        else
            echo "Invalid selection. Please try again."
        fi
    done
}
function select_configuration {
    config_options=(${APPLICATIONS[$app]})
    fetch_logging_config

    echo "Current logging statuses for \"$app\":"
    for key in "${config_options[@]}"; do
        current_status=$(parse_json "['ApplicationDebugLog']['${app}DebugLog']['$key']")
        echo "$key: $current_status"
    done

    echo "Select configurations to change (separate choices with space):"
    for i in "${!config_options[@]}"; do
        echo "$((i + 1)). ${config_options[$i]}"
    done

    read -p "Enter option numbers (e.g., 1 2 3): " choices
    selected_keys=()
    for choice in $choices; do
        if [[ $choice =~ ^[1-9][0-9]*$ ]] && [ "$choice" -le "${#config_options[@]}" ]; then
            selected_keys+=("${config_options[$((choice - 1))]}")
        else
            echo "Invalid selection: $choice"
        fi
    done

    # Check if EnableAll is selected and handle its logic
    if [[ " ${selected_keys[@]} " =~ " EnableAll " ]]; then
        enabled_status=$(parse_json "['ApplicationDebugLog']['${app}DebugLog']['Enabled']")
        if [[ "$enabled_status" != "true" ]]; then
            echo "To enable all debug flags, 'Enabled' must be set to true."
            read -p "Set Enabled to true? (y/n): " enable_choice
            if [[ "$enable_choice" =~ ^[Yy]$ ]]; then
                json_data="{\"key\": \"ApplicationDebugLog.${app}DebugLog.Enabled\", \"value\": \"true\"}"
                curl -X POST "$BASE_URL/update-logging" -H "Content-Type: application/json" -d "$json_data"
                echo "Enabled has been set to true."
            else
                echo "Cannot enable all debug flags without setting 'Enabled' to true. Exiting."
                exit 1
            fi
        fi

        # Set EnableAll and all other debug flags to true
        json_data="{\"key\": \"ApplicationDebugLog.${app}DebugLog.EnableAll\", \"value\": \"true\"}"
        curl -X POST "$BASE_URL/update-logging" -H "Content-Type: application/json" -d "$json_data"
        echo "EnableAll has been set to true. All debug flags for \"$app\" have been enabled."

        for key in "${config_options[@]}"; do
            if [[ "$key" != "Enabled" && "$key" != "EnableAll" ]]; then
                json_data="{\"key\": \"ApplicationDebugLog.${app}DebugLog.${key}\", \"value\": \"true\"}"
                curl -X POST "$BASE_URL/update-logging" -H "Content-Type: application/json" -d "$json_data"
                echo "$key has been set to true."
            fi
        done
        return
    fi

    # Check if Enabled is true before allowing other flag changes
    enabled_status=$(parse_json "['ApplicationDebugLog']['${app}DebugLog']['Enabled']")
    if [[ "$enabled_status" != "true" ]]; then
        echo "To modify other flags, 'Enabled' must be set to true."
        read -p "Set Enabled to true? (y/n): " enable_choice
        if [[ "$enable_choice" =~ ^[Yy]$ ]]; then
            json_data="{\"key\": \"ApplicationDebugLog.${app}DebugLog.Enabled\", \"value\": \"true\"}"
            curl -X POST "$BASE_URL/update-logging" -H "Content-Type: application/json" -d "$json_data"
            echo "Enabled has been set to true."
        else
            echo "Cannot modify other flags without setting 'Enabled' to true. Exiting."
            exit 1
        fi
    fi

    # Loop through selected flags and apply changes
    for key in "${selected_keys[@]}"; do
        if [[ "$key" != "Enabled" && "$key" != "EnableAll" ]]; then
            read -p "Set $key to true or false? (default: false): " new_value
            new_value="${new_value:-false}"
            json_data="{\"key\": \"ApplicationDebugLog.${app}DebugLog.${key}\", \"value\": \"$new_value\"}"
            curl -X POST "$BASE_URL/update-logging" -H "Content-Type: application/json" -d "$json_data"
            echo "$key has been set to $new_value."
        fi
    done
}


function main {
    fetch_logging_config
    enable_debug_log

    while true; do
        select_application
        select_configuration

        read -p "Do you want to continue? (y/n): " continue_choice
        if [[ "$continue_choice" != "y" ]]; then
            echo "Exiting."
            break
        fi
    done
}

# Run the main function
main
