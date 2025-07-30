package main

import (
	"encoding/json"
	"fmt"
	"io/ioutil"
	"log"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// BuildConfig structures matching our JSON file
type BuildConfig struct {
	Server    BuildServerConfig `json:"server"`
	Auth      BuildAuthConfig   `json:"auth"`
	StaticEnv BuildStaticEnv    `json:"staticEnv"`
	Cert      BuildCertConfig   `json:"certificate"`
}

type BuildServerConfig struct {
	TcpPort                    string `json:"tcpPort"`
	StaticContentPort          string `json:"staticContentPort"`
	WebsocketPort              string `json:"websocketPort"`
	HealthCheckServicePort     string `json:"healthCheckServicePort"`
	ServerHost                 string `json:"serverHost"`
	SessionStoreSecret         string `json:"sessionStoreSecret"`
	ServerLoggerConstant       string `json:"serverLoggerConstant"`
	EnableDebuggingMode        bool   `json:"enableDebuggingMode"`
	BypassDatabaseSessionCheck bool   `json:"bypassDatabaseSessionCheck"`
	ReverseProxyHost           string `json:"reverseProxyHost"`
}

type BuildAuthConfig struct {
	JwtSigningKey                  string `json:"jwtSigningKey"`
	InternalApiKey                 string `json:"internalApiKey"`
	IpProApiKey                    string `json:"ipProApiKey"`
	IpProApiQueryKey               string `json:"ipProApiQueryKey"`
	CookieEncryptionKey            string `json:"cookieEncryptionKey"`
	AesEncryptionKey               string `json:"aesEncryptionKey"`
	AuthTokenHeaderName            string `json:"authTokenHeaderName"`
	ProxyAuthenticationUsername    string `json:"proxyAuthenticationUsername"`
	ProxyAuthenticationPassword    string `json:"proxyAuthenticationPassword"`
	DeviceRestrictionEncryptionKey string `json:"deviceRestrictionEncryptionKey"`
}

type BuildStaticEnv struct {
	GoogleAppKey                         string `json:"googleAppKey"`
	FeatureNameKeyCasb                   string `json:"featureNameKeyCasb"`
	GoogleAccessTokenKey                 string `json:"googleAccessTokenKey"`
	ServerOperationsId                   string `json:"serverOperationsId"`
	ServerOperationName                  string `json:"serverOperationName"`
	InvalidTokenUuid                     string `json:"invalidTokenUuid"`
	EncryptionMechanismXor               string `json:"encryptionMechanismXor"`
	EncryptionMechanismRot13             string `json:"encryptionMechanismRot13"`
	EncryptionMechanismDynamicRotEncrypt string `json:"encryptionMechanismDynamicRotEncrypt"`
}

type BuildCertConfig struct {
	CaFolderPath string `json:"caFolderPath"`
}

// Build function - rename to main to use this file
func main() {
	fmt.Println("🔨 Configuration-based Go Builder")
	fmt.Println("==================================")

	// Read config.json file
	config, err := readBuildConfig("config.json")
	if err != nil {
		log.Fatalf("❌ Error reading config.json: %v", err)
	}

	fmt.Println("✅ Configuration loaded successfully")

	// Generate ldflags from config
	ldflags := generateBuildLdflags(config)

	// Print the command that will be executed
	fmt.Println("\n🔧 Generated ldflags:")
	fmt.Println("======================")
	for i, flag := range strings.Split(ldflags, " -X ") {
		if i == 0 {
			continue // Skip the first empty part
		}
		fmt.Printf("  -X %s\n", flag)
	}

	// Fallback to direct go build
	fmt.Println("\n🔨 Nodemon not found, building with go build...")
	fmt.Println("==============================================")

	// Print the full command for reference
	fmt.Printf("\n📋 Full command being executed:\n")
	fmt.Printf("go build -ldflags \"%s\" -o agent-mitmproxy-go ./main.go\n\n", ldflags)

	cmd := exec.Command("go", "build", "-ldflags", ldflags, "-o", "agent-mitmproxy-go", "./main.go")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	err = cmd.Run()
	if err != nil {
		log.Fatalf("❌ Error building: %v", err)
	}

	fmt.Println("✅ Build successful! Binary created: agent-mitmproxy-go")
	fmt.Println("🚀 Run with: ./agent-mitmproxy-go")
}

func readBuildConfig(filename string) (*BuildConfig, error) {
	file, err := ioutil.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	var config BuildConfig
	err = json.Unmarshal(file, &config)
	if err != nil {
		return nil, fmt.Errorf("failed to parse JSON: %w", err)
	}

	return &config, nil
}

func generateBuildLdflags(config *BuildConfig) string {
	var flags []string

	// Server Configuration
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.TcpPort=%s'", config.Server.TcpPort))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.StaticContentPort=%s'", config.Server.StaticContentPort))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.WebsocketPort=%s'", config.Server.WebsocketPort))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.HealthCheckServicePort=%s'", config.Server.HealthCheckServicePort))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.ServerHost=%s'", config.Server.ServerHost))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.SessionStoreSecret=%s'", config.Server.SessionStoreSecret))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.ServerLoggerConstant=%s'", config.Server.ServerLoggerConstant))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.EnableDebuggingMode=%s'", strconv.FormatBool(config.Server.EnableDebuggingMode)))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.BypassDatabaseSessionCheck=%s'", strconv.FormatBool(config.Server.BypassDatabaseSessionCheck)))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.ReverseProxyHost=%s'", config.Server.ReverseProxyHost))

	// Authentication Configuration
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.JwtSigningKey=%s'", config.Auth.JwtSigningKey))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.InternalApiKey=%s'", config.Auth.InternalApiKey))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.IpProApiKey=%s'", config.Auth.IpProApiKey))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.IpProApiQueryKey=%s'", config.Auth.IpProApiQueryKey))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.CookieEncryptionKey=%s'", config.Auth.CookieEncryptionKey))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.AesEncryptionKey=%s'", config.Auth.AesEncryptionKey))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.AuthTokenHeaderName=%s'", config.Auth.AuthTokenHeaderName))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.ProxyAuthenticationUsername=%s'", config.Auth.ProxyAuthenticationUsername))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.ProxyAuthenticationPassword=%s'", config.Auth.ProxyAuthenticationPassword))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.DeviceRestrictionEncryptionKey=%s'", config.Auth.DeviceRestrictionEncryptionKey))

	// Certificate Configuration
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.CertificateAuthorityPath=%s'", config.Cert.CaFolderPath))

	// Static Environment Configuration
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.GoogleAppKey=%s'", config.StaticEnv.GoogleAppKey))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.FeatureNameKeyCasb=%s'", config.StaticEnv.FeatureNameKeyCasb))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.GoogleAccessTokenKey=%s'", config.StaticEnv.GoogleAccessTokenKey))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.ServerOperationsId=%s'", config.StaticEnv.ServerOperationsId))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.ServerOperationName=%s'", config.StaticEnv.ServerOperationName))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.InvalidTokenUuid=%s'", config.StaticEnv.InvalidTokenUuid))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.EncryptionMechanismXor=%s'", config.StaticEnv.EncryptionMechanismXor))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.EncryptionMechanismRot13=%s'", config.StaticEnv.EncryptionMechanismRot13))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.EncryptionMechanismDynamicRotEncrypt=%s'", config.StaticEnv.EncryptionMechanismDynamicRotEncrypt))

	return strings.Join(flags, " ")
}
