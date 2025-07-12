package grpcService

import (
	"encoding/json"
	"fmt"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	pb "mitmproxy-go/services/grpcService/messages"
	"net/http"
	"time"

	log "github.com/sirupsen/logrus"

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
	fmt.Println(envConfig.RetrieveAuditConfig().AuditReceiverAddress)
	err := connectGRPCClient(envConfig.RetrieveAuditConfig().AuditReceiverAddress)
	if err != nil {
		panic(err)
		return
	}
}

// setups sender connection with reciver of gRPC
func connectGRPCClient(address string) error {
	var err error
	dialCtx, cancel := context.WithTimeout(context.Background(), contextTimeout*time.Millisecond)
	defer cancel()

	Conn, err = grpc.DialContext(dialCtx, address, grpc.WithInsecure(), grpc.WithBlock())
	if err != nil {
		log.Println(&http.Request{}, "services/grpcService/sender.go", "func InitGRPCClient(address string) error ", "setups sender connection with receiver of gRPC", "failed to connect with Receiver", err)
		panic(err)
	}

	auditingClient = pb.NewAuditingServiceClient(Conn)
	return nil
}

// sends audit to receiver
func sendAudit(auditData SampleAuditSchema) (*pb.AuditReply, error) {
	ctx, cancel := context.WithTimeout(context.Background(), contextTimeout*time.Millisecond)
	defer cancel()

	// Convert the `auditData.Details` map to a map of strings for protobuf
	details := make(map[string]string)
	for key, value := range auditData.Details {
		details[key] = value.(string)
	}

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
	return auditingClient.Communicate(ctx, request)
}

func PrepareAudit(accessToken *jwtOperations.ProxyToken, auditingContext *AuditingContext) {
	policy, err := json.Marshal(auditingContext.Policy)
	if err != nil {
		server_log_recorder.WriteErrorLog(auditingContext.AppAccessed, envConfig.RetrieveServerConfig().ServerLoggerConstant, envConfig.RetrieveServerConfig().ServerLoggerConstant, "services/grpcService/sender.go", "grpcService", "func PrepareAudit(accessToken *jwtOperations.ProxyToken, auditingContext AuditingContext)", &http.Request{}, err.Error(), "Error occurred while decoding access token message in sender")
	}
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
	_, err = sendAudit(auditRequest)
	if err != nil {
		server_log_recorder.WriteErrorLog(auditingContext.AppAccessed, envConfig.RetrieveServerConfig().ServerLoggerConstant, envConfig.RetrieveServerConfig().ServerLoggerConstant, "services/grpcService/sender.go", "grpcService", "func PrepareAudit(accessToken *jwtOperations.ProxyToken, auditingContext AuditingContext)", &http.Request{}, err.Error(), "Error occured while sending message from sender")
	}
}
