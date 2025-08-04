package grpcService

import (
	"encoding/json"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	pb "mitmproxy-go/services/grpcService/messages"
	"time"
	"golang.org/x/net/context"
	"google.golang.org/grpc"
)

// Sample Auditing Schema for gRPC request
type SampleAuditSchema struct {
	Service     string                 `json:"service"`
	User        string                 `json:"user"`
	GroupId     string                 `json:"groupId"`
	TenantId    string                 `json:"tenantId"`
	PolicyId    string                 `json:"policyId"`
	IP          string                 `json:"IP"`
	Path        string                 `json:"path"`
	AppAccessed string                 `json:"appAccessed"`
	Timestamp   time.Time              `json:"timestamp"`
	MacAddress  string                 `json:"macAddress"`
	Status      string                 `json:"status"`
	Details     map[string]interface{} `json:"details"`
	CasbApp     string                 `json:"casbApp"`
	Policy      string                 `json:"policy"`
}

type AuditingContext struct {
	Status      string
	Details     string
	IP          string
	Path        string
	AppAccessed string
	CasbApp     string
	Policy      *jwtOperations.RestrictionPolicy
	PolicyId    string
}

var auditingClient pb.AuditingServiceClient
var Conn *grpc.ClientConn

const contextTimeout = 10000 //timeout time in ms

func EstablishGrpcConnection() {
	logger.Info("Starting gRPC connection establishment")
	logger.Debug("gRPC connection details - AuditReceiverAddress: %s, ContextTimeout: %d ms",
		envConfig.RetrieveAuditConfig().AuditReceiverAddress, contextTimeout)

	err := connectGRPCClient(envConfig.RetrieveAuditConfig().AuditReceiverAddress)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to establish gRPC connection to audit receiver")
		logger.Debug("gRPC connection establishment failed - Address: %s, Timeout: %d ms",
			envConfig.RetrieveAuditConfig().AuditReceiverAddress, contextTimeout)
		panic(err)
		return
	}

	logger.Info("gRPC connection established successfully")
	logger.Debug("gRPC client connection ready - Address: %s", envConfig.RetrieveAuditConfig().AuditReceiverAddress)
}

// setups sender connection with reciver of gRPC
func connectGRPCClient(address string) error {
	logger.Info("Starting gRPC client connection establishment")
	logger.Debug("Initiating gRPC client connection - Address: %s, Timeout: %d ms", address, contextTimeout)

	var err error
	dialCtx, cancel := context.WithTimeout(context.Background(), contextTimeout*time.Millisecond)
	defer cancel()

	logger.Debug("Creating gRPC dial context with timeout")
	Conn, err = grpc.DialContext(dialCtx, address, grpc.WithInsecure(), grpc.WithBlock())
	if err != nil {
		logger.ErrorWithErr(err, "Failed to connect gRPC client to receiver")
		logger.Debug("gRPC dial context failed - Address: %s, Timeout: %d ms, Error: %v", address, contextTimeout, err)
		panic(err)
	}

	logger.Info("gRPC connection created successfully, initializing auditing client")
	auditingClient = pb.NewAuditingServiceClient(Conn)
	logger.Info("Auditing service client initialized successfully")
	logger.Debug("Auditing service client initialized - Address: %s", address)
	return nil
}

// sends audit to receiver
func sendAudit(auditData SampleAuditSchema) (*pb.AuditReply, error) {
	logger.Info("Preparing to send audit data")
	logger.Debug("Audit data details - AuditData: %v", auditData)

	ctx, cancel := context.WithTimeout(context.Background(), contextTimeout*time.Millisecond)
	defer cancel()
	logger.Debug("gRPC communication context created successfully - Context: %v", ctx)

	logger.Info("Converting audit details map for protobuf serialization")
	// Convert the `auditData.Details` map to a map of strings for protobuf
	details := make(map[string]string)
	for key, value := range auditData.Details {
		details[key] = value.(string)
	}
	logger.Debug("Audit details converted - Details: %v", details)

	logger.Info("Creating audit request for gRPC communication")
	request := &pb.AuditRequest{
		Service:     auditData.Service,
		User:        auditData.User,
		GroupId:     auditData.GroupId,
		TenantId:    auditData.TenantId,
		Ip:          auditData.IP,
		Path:        auditData.Path,
		AppAccessed: auditData.AppAccessed,
		MacAddress:  auditData.MacAddress,
		Status:      auditData.Status,
		Details:     details,
		CasbApp:     auditData.CasbApp,
		Policy:      auditData.Policy,
		PolicyId:    auditData.PolicyId,
	}

	logger.Debug("Sending audit request via gRPC - Request: %v", request)
	reply, err := auditingClient.Communicate(ctx, request)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to send audit request via gRPC")
		logger.Debug("gRPC communication failed - AuditData: %v", auditData)
		return nil, err
	}

	logger.Debug("Audit request sent successfully - Reply: %v", reply)
	logger.Info("Audit request sent successfully")
	return reply, nil
}

func PrepareAudit(accessToken *jwtOperations.ProxyToken, auditingContext *AuditingContext) {
	logger.Info("Starting audit preparation")
	logger.Debug("Audit preparation details - AccessToken: %v, AuditingContext: %v",
		accessToken, auditingContext)

	logger.Info("Marshaling restriction policy to JSON")
	policy, err := json.Marshal(auditingContext.Policy)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to marshal restriction policy to JSON")
		logger.Debug("Policy marshaling failed - AppAccessed: %s, CasbApp: %s, Policy: %v",
			auditingContext.AppAccessed, auditingContext.CasbApp, auditingContext.Policy)
		return
	}
	logger.Debug("Restriction policy marshaled successfully - Policy : %s", policy)

	logger.Info("Creating audit request schema")
	auditRequest := SampleAuditSchema{
		Service:     "casb-server",
		User:        accessToken.Email,
		GroupId:     accessToken.GroupId,
		TenantId:    accessToken.TenantId,
		IP:          auditingContext.IP,
		Path:        auditingContext.Path,
		AppAccessed: auditingContext.AppAccessed,
		Timestamp:   time.Now().UTC(),
		MacAddress:  "",
		Status:      auditingContext.Status,
		Details:     map[string]interface{}{"restriction-applied-on": auditingContext.Details},
		CasbApp:     auditingContext.CasbApp,
		Policy:      string(policy),
		PolicyId:    auditingContext.PolicyId,
	}
	logger.Debug("Audit request schema created - AuditRequest: %v", auditRequest)

	logger.Info("Sending audit data via gRPC")
	_, err = sendAudit(auditRequest)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to send audit message via gRPC")
		logger.Debug("Audit sending failed - AuditRequest: %v", auditRequest)
		return
	}

	logger.Info("Audit data sent successfully")
	logger.Debug("Audit preparation completed - AccessToken: %v, AuditingContext: %v",
		accessToken, auditingContext)
}
