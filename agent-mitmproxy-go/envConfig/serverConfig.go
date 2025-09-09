package envConfig

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
)

var serverConfig *ServerConfig

var (
	TcpPort                    = ""
	StaticContentPort          = ""
	WebsocketPort              = ""
	HealthCheckServicePort     = ""
	ServerHost                 = ""
	SessionStoreSecret         = ""
	ServerLoggerConstant       = ""
	EnableDebuggingMode        = "false"
	BypassDatabaseSessionCheck = "false"
	ReverseProxyHost           = ""
	BrandingImage              = ""
	Version                    = ""
)

type ServerConfig struct {
	TcpPort                    string `mapstructure:"tcpPort"`
	StaticContentPort          string `mapstructure:"staticContentPort"`
	WebsocketPort              string `mapstructure:"websocketPort"`
	HealthCheckServicePort     string `mapstructure:"healthCheckServicePort"`
	ServerHost                 string `mapstructure:"serverHost"`
	SessionStoreSecret         string `mapstructure:"sessionStoreSecret"`
	ServerLoggerConstant       string `mapstructure:"serverLoggerConstant"`
	EnableDebuggingMode        bool   `mapstructure:"enableDebuggingMode"`
	BypassDatabaseSessionCheck bool   `mapstructure:"bypassDatabaseSessionCheck"`
	ReverseProxyHost           string `mapstructure:"reverseProxyHost"`
	BrandingImage              string `mapstructure:"brandingImage"`
	Version                    string `mapstructure:"version"`
}

// RetrieveServerConfig returns the globally configured server configuration
func RetrieveServerConfig() *ServerConfig {
	return serverConfig
}

// ImageToBase64 downloads an image from a URL and returns its base64 encoding.
func ImageToBase64(imageURL string) (string, error) {
	// Fetch the image
	resp, err := http.Get(imageURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.Status == "200" {

		// Read the image into memory
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			return "", err
		}

		dataURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString(data)
		return dataURI, nil
	} else {
		return "", fmt.Errorf("Error in downloading image from %s", imageURL)
	}
}

// Helper function to convert string to bool
func stringToBool(s string) bool {
	return s == "true" || s == "True" || s == "TRUE" || s == "1"
}

func init() {

	if BrandingImage != "" {
		if data, err := ImageToBase64(BrandingImage); err != nil {
			BrandingImage = ""
			fmt.Println("Error in converting image to base64 : ", err)
		} else {
			BrandingImage = data
		}
	}
	// Initialize the global serverConfig with ldflags values
	serverConfig = &ServerConfig{
		TcpPort:                    TcpPort,
		StaticContentPort:          StaticContentPort,
		WebsocketPort:              WebsocketPort,
		HealthCheckServicePort:     HealthCheckServicePort,
		ServerHost:                 ServerHost,
		SessionStoreSecret:         SessionStoreSecret,
		ServerLoggerConstant:       ServerLoggerConstant,
		EnableDebuggingMode:        stringToBool(EnableDebuggingMode),
		BypassDatabaseSessionCheck: stringToBool(BypassDatabaseSessionCheck),
		ReverseProxyHost:           ReverseProxyHost,
		BrandingImage:              BrandingImage,
        Version:                    Version,
	}
}
