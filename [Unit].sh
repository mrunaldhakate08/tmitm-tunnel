[Unit]
Description=Go Proxy Server Service
After=network.target

[Service]
# Command to run your Go program directly
ExecStart=/usr/bin/go run main.go

# Automatically restart if it crashes
Restart=always
RestartSec=5

# Run as root (you can change this to ec2-user if preferred)
User=root

# Set working directory to where main.go is located
WorkingDirectory=/home/ec2-user/mo-casb/sample-codes/sample-tmitmproxy-go

# Log output and errors
StandardOutput=append:/home/ec2-user/mo-casb/sample-codes/sample-tmitmproxy-go/service-logs/output.log
StandardError=append:/home/ec2-user/mo-casb/sample-codes/sample-tmitmproxy-go/service-logs/error.log

# File descriptor limit
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target