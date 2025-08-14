#!/bin/bash

BASE_URL="http://localhost:8004"

declare -A LOGGER_CONFIGURATION=(
    ["enableDebugLevel"]="Enable Debug Level Logging"
    ["enableInfoLevel"]="Enable Info Level Logging" 
    ["enableWarningLevel"]="Enable Warning Level Logging"
    ["enableErrorLevel"]="Enable Error Level Logging"
    ["enableConsoleLogging"]="Enable Console Logging"
    ["colorOutput"]="Enable Color Output"
)

function fetch_logger_config {
    loggerConfigJSON=$(curl -s -X GET "$BASE_URL/get-logger-config")

    if [[ -z "$loggerConfigJSON" || "$loggerConfigJSON" == "404 Not Found" ]]; then
        echo "Error: Unable to retrieve logger configuration from $BASE_URL/get-logger-config"
        exit 1
    fi
}

function parse_json {
    python3 -c "
import json, sys
data = json.load(sys.stdin)
value = data$1
if isinstance(value, bool):
    print(str(value).lower())
else:
    print(value)
" <<< "$loggerConfigJSON"
}

function display_current_logger_configuration {
    echo "=== Current Logger Configuration ==="
    for key in "${!LOGGER_CONFIGURATION[@]}"; do
        current_value=$(parse_json "['$key']")
        printf "%-25s: %-8s\n" "$key" "$current_value"
    done
    echo ""
}

function update_single_logger_configuration {
    while true; do
        echo "Select logger configuration(s) to update:"
        
        keys=()
        i=1
        for key in "${!LOGGER_CONFIGURATION[@]}"; do
            current_value=$(parse_json "['$key']")
            echo "$i. $key (current value: $current_value)"
            keys+=("$key")
            ((i++))
        done
        echo "$i. Exit to main menu"
        
        echo -n "Enter option number(s) separated by spaces (e.g., 1 3 5) or single number (1-$i): "
        read -a selections
        
        for selection in "${selections[@]}"; do
            if [[ "$selection" == "$i" ]]; then
                return 0
            fi
        done
        
        valid_selections=()
        invalid_found=false
        
        for selection in "${selections[@]}"; do
            if [[ ! "$selection" =~ ^[1-9][0-9]*$ ]] || [ "$selection" -gt "${#keys[@]}" ]; then
                echo "Invalid selection: $selection"
                invalid_found=true
            else
                valid_selections+=("$selection")
            fi
        done
        
        if [[ "$invalid_found" == true ]]; then
            echo "Please try again with valid option numbers."
            echo ""
            continue
        fi

        for selection in "${valid_selections[@]}"; do
            selected_key="${keys[$((selection-1))]}"
            current_value=$(parse_json "['$selected_key']")
            
            while true; do
                echo ""
                echo "Configuring: $selected_key - Current value: $current_value"
                echo -n "Set to (true/false) or 'skip' to skip this setting or 'exit' to go back to main menu: "
                read new_value
                
                if [[ "$new_value" == "exit" || "$new_value" == "EXIT" ]]; then
                    return 0
                fi
                
                if [[ "$new_value" == "skip" || "$new_value" == "SKIP" ]]; then
                    echo "Skipped $selected_key"
                    break
                fi
                
                if [[ "$new_value" != "true" && "$new_value" != "false" ]]; then
                    echo "Invalid value. Please enter 'true', 'false', 'skip', or 'exit'."
                    continue
                fi
                
                json_data="{\"key\": \"$selected_key\", \"value\": \"$new_value\"}"
                response=$(curl -s -X POST "$BASE_URL/update-logger-config" -H "Content-Type: application/json" -d "$json_data")
                
                if [[ "$response" == *"Successfully"* ]]; then
                    echo "✓ $response"
                else
                    echo "✗ Failed to update. Server response: $response"
                fi
                break
            done
        done
        
        echo ""
        echo "Finished updating selected settings."
        break
    done
}

function update_all_logger_configuration {
    while true; do
        echo "Update all logger configuration:"
        echo "1. Enable all logger configuration"
        echo "2. Disable all logger configuration"
        echo "3. Exit to main menu"
        echo -n "Choose option (1-3): "
        read choice
        
        case $choice in
            1)
                enable_value="true"
                action="enable"
                break
                ;;
            2)
                enable_value="false"
                action="disable"
                break
                ;;
            3)
                return 0
                ;;
            *)
                echo "Invalid choice. Please select 1, 2, or 3."
                echo ""
                continue
                ;;
        esac
    done
    
    json_data="{\"enable\": $(echo $enable_value)}"
    response=$(curl -s -X POST "$BASE_URL/update-all-logger-config" -H "Content-Type: application/json" -d "$json_data")
    
    success=$(echo "$response" | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    print(data.get('success', 'false'))
except:
    print('false')
")
    
    if [[ "$success" == "True" ]]; then
        echo "✓ All logger configuration have been ${action}d successfully."
    else
        echo "✗ Failed to update all logger configuration. Server response: $response"
    fi
}

function show_menu {
    echo "=== Logger Configuration Management ==="
    echo "1. View current logger configuration"
    echo "2. Update single logger"
    echo "3. Enable/Disable all logger"
    echo "4. Exit"
    echo -n "Choose an option (1-4): "
}

function main {
    fetch_logger_config
    display_current_logger_configuration

    while true; do
        show_menu
        read choice
        echo ""
        
        case $choice in
            1)
                fetch_logger_config
                display_current_logger_configuration
                echo "Press Enter to continue..."
                read
                clear
                ;;
            2)
                fetch_logger_config
                update_single_logger_configuration
                continue
                ;;
            3)
                update_all_logger_configuration
                continue
                ;;
            4)
                echo "Exiting logger configuration tool."
                exit 0
                ;;
            *)
                echo "Invalid option. Please choose between 1-4."
                echo ""
                continue
                ;;
        esac
    done
}

if ! command -v curl &> /dev/null; then
    echo "Error: curl is required but not installed."
    exit 1
fi

if ! command -v python3 &> /dev/null; then
    echo "Error: python3 is required but not installed."
    exit 1
fi

main
