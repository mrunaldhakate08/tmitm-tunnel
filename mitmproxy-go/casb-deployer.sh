#!/bin/bash

# Description-
########################################################################################################################
# Script Description: CASB Server(MITM) Deployment Script
#
# The purpose of this script is to streamline the deployment process of the server
# It provides an interactive menu with several deployment options and CASB service setup.
########################################################################################################################

# Define color codes
RED="\e[31m"
GREEN="\e[32m"
YELLOW="\e[1;33m"
AQUA="\e[36m"
RESET="\e[0m"
BOLD="\e[1m"

BUILD_BACKUP_DIRECTORY="casb-build-backup"
CASB_SERVICE_FILE="casb-mitm.service"
SYSTEM_SERVICES_DIRECTORY="/etc/systemd/system"

list_backup_directory_contents() {
  local directory="$PWD/$BUILD_BACKUP_DIRECTORY"

  # Check if the directory exists
  if [ ! -d "$directory" ]; then
    echo "Directory '$directory' does not exist."
    return 1
  fi

  file_list=$(ls -1t $directory)

  echo -e "${BOLD}${AQUA}Available CASB Builds - ${RESET}"
  echo -e "${BOLD}${YELLOW}"
  # Initialize a counter variable
  counter=1

  # Loop through each line in the file_list
  while IFS= read -r line; do
    # Print the line number and the line itself
    printf "%d - %s\n" "$counter" "$line"
    # Increment the counter
    ((counter++))
  done <<<"$file_list"
  echo -e "${RESET}"
}

generate_casb_service_file() {
  local source_file="$PWD/deploymentScripts/$CASB_SERVICE_FILE"
  local destination_file="$PWD/$CASB_SERVICE_FILE"
  local working_directory="$PWD"
  local build_path="$PWD/mitmproxy-go"

  # Copy the file
  cp "$source_file" "$destination_file"

  # Replace placeholders in the copied file
  sed -i "s|WORKING_DIRECTORY|$working_directory|g" "$destination_file"
  sed -i "s|BUILD_PATH|$build_path|g" "$destination_file"
}

build_new_server_build() {
  echo -e "${BOLD}${YELLOW}[-] Started making the new server Build${RESET}"
  go mod tidy
  go build -o mitmproxy-go main.go
  sudo setcap 'cap_net_bind_service=+ep' mitmproxy-go
  echo -e "${BOLD}${GREEN}[+] Server Build generated successfully.!!${RESET}"
  echo ""
}

move_and_rename_casb_build_to_backup() {
  local source_filename="mitmproxy-go"

  echo -e "${BOLD}${YELLOW}[-] Checking Backup Directory${RESET}"

  # Check if the source file exists
  if [ ! -f "$PWD/$source_filename" ]; then
    echo "Build file does not exist."
    return 1
  fi

  # Create the destination folder if it doesn't exist
  mkdir -p "$BUILD_BACKUP_DIRECTORY"
  echo -e "${BOLD}${GREEN}[+] Backup Directory Found${RESET}"
  echo ""
  # Get the current date-time stamp
  local timestamp=$(date +"__%d-%m-%Y_%H-%M-%S")

  # Generate the new file name with the timestamp
  local new_filename="${source_filename}-${timestamp}"

  echo -e "${BOLD}${YELLOW}[-] Creating Backup Build for current version${RESET}"

  # Move the file to the destination folder and rename it
  mv "$PWD/$source_filename" "$BUILD_BACKUP_DIRECTORY/$new_filename"
  echo -e "${BOLD}${GREEN}[+] Current CASB Server Build backup completed. ${RESET}"
  echo ""

}

copy_and_rename_casb_build_to_backup() {

  local source_filename="mitmproxy-go"

  # Check if the source file exists
  if [ ! -f "$PWD/$source_filename" ]; then
    echo "Build file does not exist."
    return 1
  fi

  # Create the destination folder if it doesn't exist
  mkdir -p "$BUILD_BACKUP_DIRECTORY"

  # Get the current date-time stamp
  local timestamp=$(date +"%d-%m-%Y_%H-%M-%S")

  # Generate the new file name with the timestamp
  local new_filename="${source_filename}-${timestamp}"

  # Move the file to the destination folder and rename it
  cp "$PWD/$source_filename" "$BUILD_BACKUP_DIRECTORY/$new_filename"

  echo "File moved and renamed to: $BUILD_BACKUP_DIRECTORY/$new_filename"
}

move_and_rename_casb_build_from_backup() {
  version=$1
  cp $PWD/$BUILD_BACKUP_DIRECTORY/$version $PWD/mitmproxy-go
}

move_casb_service_file_to_system() {
  local source_file="$PWD/$CASB_SERVICE_FILE"

  # Check if the source file exists
  if [ ! -f "$source_file" ]; then
    echo "Source file $source_file does not exist."
    return 1
  fi

  # Copy the service file to the destination folder
  sudo cp "$source_file" "$SYSTEM_SERVICES_DIRECTORY/"

  # Enable and start the service
  sudo systemctl enable "$CASB_SERVICE_FILE"
  sudo systemctl start "$CASB_SERVICE_FILE"

  echo "Service $CASB_SERVICE_FILE enabled and started."
}

setup_casb_service() {
  echo -e "${BOLD}${YELLOW}[-] Generating CASB service file${RESET}"
  generate_casb_service_file
  echo -e "${BOLD}${GREEN}[+] CASB service file generated successfully..!!${RESET}"
  echo ""
  echo -e "${BOLD}${YELLOW}[-] Setting up CASB service file${RESET}"
  move_casb_service_file_to_system
  echo -e "${BOLD}${GREEN}[+] CASB service configured successfully..!!${RESET}"
  echo ""
}

restart_casb_service() {
  echo -e "${BOLD}${YELLOW}[-] Restarting CASB service${RESET}"
  sudo systemctl restart "$CASB_SERVICE_FILE"
  echo -e "${BOLD}${GREEN}[+] CASB service restarted successfully..!!${RESET}"
}

deploy_new_build_casb() {
  move_and_rename_casb_build_to_backup
  build_new_server_build
  restart_casb_service
  echo -e "${BOLD}${GREEN}New Build Deployed Successfully..!!${RESET}"

}

deploy_backup_build() {
  list_backup_directory_contents
  read -p "$(echo -e ${BOLD}${RED}Enter the Build Version:) ${RESET}" version
  move_and_rename_casb_build_from_backup $version
  restart_casb_service
}

setup_deployment_user() {
  id -u casb-user 2>/dev/null
  if [ $? -eq 0 ]; then
    echo -e "${BOLD}${GREEN}User already exists${RESET}"
    echo ""
  else
    echo "User does not exist"
    echo -e "${BOLD}${YELLOW}[-] Creating User Group for CASB service${RESET}"
    echo ""
    sudo groupadd casb-user
    echo -e "${BOLD}${YELLOW}[-] Creating User for  CASB service${RESET}"
    echo ""
    sudo useradd -g casb-user -s /bin/bash casb-user
    echo -e "${BOLD}${YELLOW}[-] Creating Authentication for user to access CASB service${RESET}"
    echo ""
    echo "Mini2k22" | sudo passwd --stdin casb-user
    echo -e "${BOLD}${GREEN}User for Deployment created and configured successfully${RESET}"
  fi
}

function main_menu() {
  echo -e "${BOLD}${AQUA}Select an option:${RESET}"
  echo -e "${BOLD}${YELLOW}    1 - Configure CASB Service${RESET}"
  echo -e "${BOLD}${YELLOW}    2 - Restart CASB Service${RESET}"
  echo -e "${BOLD}${YELLOW}    3 - Backup Existing Build and Deploy New CASB Build${RESET}"
  echo -e "${BOLD}${YELLOW}    4 - Backup Current CASB Build${RESET}"
  echo -e "${BOLD}${YELLOW}    5 - Restore to CASB Build to a version${RESET}"
  echo -e "${BOLD}${YELLOW}    6 - Setup CASB User to Deploy Service${RESET}"
  echo -e "${BOLD}${YELLOW}    0 - Exit${RESET}"
  read -p "$(echo -e ${BOLD}${RED}Enter Choice -) " choice
  echo -e "${RESET}"
}

while true; do
  main_menu

  case $choice in
  1)
    clear
    setup_casb_service
    exit
    ;;
  2)
    clear
    restart_casb_service
    exit
    ;;
  3)
    clear
    deploy_new_build_casb
    exit
    ;;
  4)
    clear
    copy_and_rename_casb_build_to_backup
    exit
    ;;
  5)
    clear
    deploy_backup_build
    exit
    ;;
  6)
    clear
    setup_deployment_user
    exit
    ;;
  0)
    echo -e "${BOLD}${GREEN}[+] Exiting the script.${RESET}"
    exit
    ;;
  *)
    clear
    echo -e "${BOLD}${RED}Invalid choice. Please select a valid option.${RESET}"
    ;;
  esac
done
