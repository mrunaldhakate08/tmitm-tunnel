#!/bin/bash

# Set the base URL for the logging service
BASE_URL="http://localhost:8004"

# Define applications and their configurations
declare -A APPLICATIONS=(
    ["ShopifyPlus"]="Enabled SamlDebugLog CookieDebugLog RestrictionDebugLog CasbDebugLog SsoDebugLog MultiStaffDebugLog ResponseDebugLog RequestDebugLog EncryptionDebugLog DecryptionDebugLog JwtDebugLog MongoDebugLog ProxyDebugLog"
    ["ShopifyNonPlus"]="Enabled SamlDebugLog CookieDebugLog RestrictionDebugLog CasbDebugLog SsoDebugLog MultiStaffDebugLog ResponseDebugLog RequestDebugLog EncryptionDebugLog DecryptionDebugLog JwtDebugLog MongoDebugLog ProxyDebugLog"
    ["Google"]="Enabled SamlDebugLog CookieDebugLog RestrictionDebugLog CasbDebugLog SsoDebugLog MultiStaffDebugLog ResponseDebugLog RequestDebugLog EncryptionDebugLog DecryptionDebugLog JwtDebugLog MongoDebugLog ProxyDebugLog"
    ["Office365"]="Enabled SamlDebugLog CookieDebugLog RestrictionDebugLog CasbDebugLog SsoDebugLog MultiStaffDebugLog ResponseDebugLog RequestDebugLog EncryptionDebugLog DecryptionDebugLog JwtDebugLog MongoDebugLog ProxyDebugLog"
    ["Atlassian"]="Enabled SamlDebugLog CookieDebugLog RestrictionDebugLog CasbDebugLog SsoDebugLog MultiStaffDebugLog ResponseDebugLog RequestDebugLog EncryptionDebugLog DecryptionDebugLog JwtDebugLog MongoDebugLog ProxyDebugLog"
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
    # Use Python to extract values from JSON
    python3 -c "
import json, sys
data = json.load(sys.stdin)
print(data$1)
" <<< "$loggingConfigJSON"
}

function enable_debug_log {
    # Extract EnableDebugLog value using Python
    enable_debug_value=$(parse_json '["EnableDebugLog"]')

    if [[ "$enable_debug_value" == "null" ]]; then
        echo "Error: EnableDebugLog key not found in the logging configuration."
        exit 1
    fi

    if [[ "$enable_debug_value" != "true" ]]; then
        echo "EnableDebugLog is currently set to false. You must enable it before configuring application logs."
        read -p "Do you want to enable EnableDebugLog? (y/n): " enable_choice
        if [[ "$enable_choice" == "y" ]]; then
            # Prepare JSON data to update EnableDebugLog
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
        # Fetch current status using Python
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

    if [[ " ${selected_keys[@]} " =~ " Enabled " ]]; then
        read -p "Set Enabled to true or false? (default: false): " enabled_value
        enabled_value="${enabled_value:-false}"
        json_data="{\"key\": \"ApplicationDebugLog.${app}DebugLog.Enabled\", \"value\": \"$enabled_value\"}"
        curl -X POST "$BASE_URL/update-logging" -H "Content-Type: application/json" -d "$json_data"
        echo "Enabled has been set to $enabled_value."

        if [[ "$enabled_value" == "true" ]]; then
            for key in "${config_options[@]:1}"; do
                json_data="{\"key\": \"ApplicationDebugLog.${app}DebugLog.${key}\", \"value\": \"true\"}"
                curl -X POST "$BASE_URL/update-logging" -H "Content-Type: application/json" -d "$json_data"
            done
            return
        fi
    fi

    for key in "${selected_keys[@]}"; do
        if [[ "$key" != "Enabled" ]]; then
            read -p "Set $key to true or false? (default: false): " new_value
            new_value="${new_value:-false}"
            json_data="{\"key\": \"ApplicationDebugLog.${app}DebugLog.${key}\", \"value\": \"$new_value\"}"
            curl -X POST "$BASE_URL/update-logging" -H "Content-Type: application/json" -d "$json_data"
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
