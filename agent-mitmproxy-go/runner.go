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

// Config structures matching our JSON file
type Config struct {
	Server    ServerConfig `json:"server"`
	Auth      AuthConfig   `json:"auth"`
	StaticEnv StaticEnv    `json:"staticEnv"`
	Cert      CertConfig   `json:"certificate"`
}

type ServerConfig struct {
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
	BrandingImage              string `json:"brandingImage"`
	Version                    string `json:"version"`
}

type AuthConfig struct {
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
	AgentApiKey                    string `json:"agentApiKey"`
}

type StaticEnv struct {
	Office365AppKey                      string `json:"office365AppKey"`
	GoogleAppKey                         string `json:"googleAppKey"`
	ValgenesisAppKey                     string `json:"valgenesisAppKey"`
	WrikeAppKey                          string `json:"wrikeAppKey"`
	OdooAppKey                           string `json:"odooAppKey"`
	FeatureNameKeyCasb                   string `json:"featureNameKeyCasb"`
	AccessTokenKey                       string `json:"accessTokenKey"`
	ServerOperationsId                   string `json:"serverOperationsId"`
	ServerOperationName                  string `json:"serverOperationName"`
	InvalidTokenUuid                     string `json:"invalidTokenUuid"`
	EncryptionMechanismXor               string `json:"encryptionMechanismXor"`
	EncryptionMechanismRot13             string `json:"encryptionMechanismRot13"`
	EncryptionMechanismDynamicRotEncrypt string `json:"encryptionMechanismDynamicRotEncrypt"`
}

type CertConfig struct {
	CaFolderPath string `json:"caFolderPath"`
}

func main() {
	RunWithConfig()
}

// RunWithConfig reads config.json and runs the application with nodemon and ldflags
func RunWithConfig() {
	fmt.Println("🚀 Configuration-based Go Runner")
	fmt.Println("==================================")

	// Read config.json file
	config, err := readConfig("config.json")
	if err != nil {
		log.Fatalf("❌ Error reading config.json: %v", err)
	}

	fmt.Println("✅ Configuration loaded successfully")

	// Generate ldflags from config
	ldflags := generateLdflags(config)

	// Print the command that will be executed
	fmt.Println("\n🔧 Generated ldflags:")
	fmt.Println("======================")
	for i, flag := range strings.Split(ldflags, " -X ") {
		if i == 0 {
			continue // Skip the first empty part
		}
		fmt.Printf("  -X %s\n", flag)
	}

	// Check if nodemon is available
	if isNodemonAvailable() {
		// Use nodemon if available
		fmt.Println("\n🏃 Running with nodemon (hot reload enabled)...")
		fmt.Println("================================================")

		// Construct the complete go run command with ldflags
		goRunCmd := fmt.Sprintf("go run -ldflags \"%s\" main.go", ldflags)

		// Print the full command for reference
		fmt.Printf("\n📋 Full command being executed:\n")
		fmt.Printf("sudo nodemon --exec \"%s\" --signal SIGTERM\n\n", goRunCmd)

		cmd := exec.Command("sudo", "nodemon", "--exec", goRunCmd, "--signal", "SIGTERM")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		cmd.Stdin = os.Stdin

		err = cmd.Run()
		if err != nil {
			log.Fatalf("❌ Error running with nodemon: %v", err)
		}
	} else {
		// Fallback to direct go run
		fmt.Println("\n🏃 Nodemon not found, running with sudo go run main.go...")
		fmt.Println("=========================================================")

		// Print the full command for reference
		fmt.Printf("\n📋 Full command being executed:\n")
		fmt.Printf("sudo go run -ldflags \"%s\" main.go\n\n", ldflags)

		cmd := exec.Command("sudo", "go", "run", "-ldflags", ldflags, "main.go")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		cmd.Stdin = os.Stdin

		err = cmd.Run()
		if err != nil {
			log.Fatalf("❌ Error running with go run: %v", err)
		}
	}
}

// GenerateCommand generates the nodemon command string without executing it
func GenerateCommand() string {
	config, err := readConfig("config.json")
	if err != nil {
		log.Fatalf("❌ Error reading config.json: %v", err)
	}

	ldflags := generateLdflags(config)
	goRunCmd := fmt.Sprintf("go run -ldflags \"%s\" main.go", ldflags)
	return fmt.Sprintf("sudo nodemon --exec \"%s\" --signal SIGTERM", goRunCmd)
}

// isNodemonAvailable checks if nodemon command is available on the system
func isNodemonAvailable() bool {
	cmd := exec.Command("which", "nodemon")
	err := cmd.Run()
	return err == nil
}

func readConfig(filename string) (*Config, error) {
	file, err := ioutil.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	var config Config
	err = json.Unmarshal(file, &config)
	if err != nil {
		return nil, fmt.Errorf("failed to parse JSON: %w", err)
	}

	return &config, nil
}

func generateLdflags(config *Config) string {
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
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.BrandingImage=%s'", config.Server.BrandingImage))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.Version=%s'", config.Server.Version))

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
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.AgentApiKey=%s'", config.Auth.AgentApiKey))

	// Certificate Configuration
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.CertificateAuthorityPath=%s'", config.Cert.CaFolderPath))

	// Static Environment Configuration
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.Office365AppKey=%s'", config.StaticEnv.Office365AppKey))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.GoogleAppKey=%s'", config.StaticEnv.GoogleAppKey))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.ValgenesisAppKey=%s'", config.StaticEnv.ValgenesisAppKey))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.WrikeAppKey=%s'", config.StaticEnv.WrikeAppKey))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.OdooAppKey=%s'", config.StaticEnv.OdooAppKey))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.FeatureNameKeyCasb=%s'", config.StaticEnv.FeatureNameKeyCasb))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.AccessTokenKey=%s'", config.StaticEnv.AccessTokenKey))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.ServerOperationsId=%s'", config.StaticEnv.ServerOperationsId))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.ServerOperationName=%s'", config.StaticEnv.ServerOperationName))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.InvalidTokenUuid=%s'", config.StaticEnv.InvalidTokenUuid))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.EncryptionMechanismXor=%s'", config.StaticEnv.EncryptionMechanismXor))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.EncryptionMechanismRot13=%s'", config.StaticEnv.EncryptionMechanismRot13))
	flags = append(flags, fmt.Sprintf("-X 'agent-mitmproxy-go/envConfig.EncryptionMechanismDynamicRotEncrypt=%s'", config.StaticEnv.EncryptionMechanismDynamicRotEncrypt))

	return strings.Join(flags, " ")
}
