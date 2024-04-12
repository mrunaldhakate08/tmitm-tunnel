MITM_SERVER_IMAGE_NAME="miniorange-rp-mitmproxy-server-go"
MITM_SERVER_CONTAINER_NAME="morp_mitmproxy_server_go_container"
MITM_SERVER_SERVICE_NAME="mitmproxy_server_go"

#Server configs PAths
#Backup Dir
MITM_SERVER_CONFIG_PATH="/home/ec2-user/config"
MITM_ENV_CONFIG_PATH=${MITM_SERVER_CONFIG_PATH}"/envConfig/*"
MITM_CA_CERT_PATH=${MITM_SERVER_CONFIG_PATH}"/CA-cert/*"

#Destination Dir
MITM_ENV_CONFIG_DESTINATION_PATH=${PWD}"/mitmproxy-go/.envConfig/"
MITM_CA_CERT_DESTINATION_PATH=${PWD}"/mitmproxy-go/certificateAuthority"

#get running container image Id
function get_runnning_container_image_ids(){
    image_id=$(docker images --filter "reference=$1" --format "{{.ID}}")
    echo $image_id
}

#build docker image
function build_mitm_proxy_server_image() {
    echo ""
    echo -e "Copying server configs from Backup Directory..."
    cp -rf $MITM_ENV_CONFIG_PATH $MITM_ENV_CONFIG_DESTINATION_PATH && cp -rf ${MITM_CA_CERT_PATH} ${MITM_CA_CERT_DESTINATION_PATH} && echo -e " Copied Server Configs. "
    echo "Building MITM Proxy server image"
    docker build --no-cache -t $MITM_SERVER_IMAGE_NAME .
}


function start_mitm_proxy_server(){
    echo ""
    # Check if the container exists
    if docker ps -a --filter "name=$MITM_SERVER_CONTAINER_NAME" --format '{{.Names}}' | grep -q "$MITM_SERVER_CONTAINER_NAME"; then
            echo -e " Container '$MITM_SERVER_CONTAINER_NAME' already exists. Stopping and removing it..."
            docker stop $MITM_SERVER_CONTAINER_NAME && docker rm $MITM_SERVER_CONTAINER_NAME
    fi
    # Kill the 443 PORT to start the Frontend server
    kill -9 $(lsof -t -i tcp:443)
    echo "Killed Port - 443"
    echo "MITM Server Deployment started..!! "
    docker-compose up -d $MITM_SERVER_SERVICE_NAME
}

# Exit script with exit code 1 if error occurs while building serivce's image
function handle_error() {
    echo ""
    echo "Error Occurred while building "$1" service. Exiting script..."
    exit 1
}

# Rollback individual service by tagging the previous running image to latest
function rollback_service(){
    echo ""
    echo "Rolling Back "$1" Service !"
    docker tag "$3" "$2:latest" && docker-compose up -d "$4" && echo ""$1" Service rolled backed Successfully!"
}

# Get the status of the container for updated built containers and rollback any crashed service
function check_service_status_and_handle_rollback(){
    echo ""
    if [ "$( docker container inspect -f '{{.State.Status}}' $MITM_SERVER_CONTAINER_NAME )" = "running" ]; then
        echo "MITM Proxy Service is running successfully"
    else
        echo "MITM Proxy Service Crashed! ROLLING BACK..."
        echo "Attaching logs..."
        echo ${docker logs $MITM_SERVER_CONTAINER_NAME}
        docker stop $MITM_SERVER_CONTAINER_NAME && docker rm $MITM_SERVER_CONTAINER_NAME
        rollback_service "MITM Proxy server" $MITM_SERVER_CONTAINER_NAME $mo_mitm_server_image_id $MITM_SERVER_SERVICE_NAME
        exit 1
    fi
}


mo_mitm_server_image_id=$(get_runnning_container_image_ids $MITM_SERVER_CONTAINER_NAME)
docker system prune -f && docker image prune -af

build_mitm_proxy_server_image || handle_error "MITM Proxy Server"
start_mitm_proxy_server
check_service_status_and_handle_rollback