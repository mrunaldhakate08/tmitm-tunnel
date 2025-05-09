package envConfig

import (
	"fmt"
	"log"
	"reflect"
	"strings"

	"github.com/spf13/viper"
)

// Global variable for logging configuration
var loggingConfig *LoggingConfig

// Structure to map logging configurations from the YAML
type LoggingConfig struct {
	EnableDebugLog      bool                      `yaml:"enableDebugLog"`
	ApplicationDebugLog ApplicationDebugLogConfig `yaml:"applicationDebugLog"`
}

// ApplicationDebugLogConfig represents the debug logging configuration for each application.
type ApplicationDebugLogConfig struct {
	ShopifyPlusDebugLog    AppDebugConfig `yaml:"shopifyPlusDebugLog"`
	ShopifyNonPlusDebugLog AppDebugConfig `yaml:"shopifyNonPlusDebugLog"`
	GoogleDebugLog         AppDebugConfig `yaml:"googleDebugLog"`
	Office365DebugLog      AppDebugConfig `yaml:"office365DebugLog"`
	AtlassianDebugLog      AppDebugConfig `yaml:"atlassianDebugLog"`
	GithubDebugLog         AppDebugConfig `yaml:"githubDebugLog"`
	SlackDebugLog          AppDebugConfig `yaml:"slackDebugLog"`
	AsanaDebugLog          AppDebugConfig `yaml:"asanaDebugLog"`
	FigmaDebugLog          AppDebugConfig `yaml:"figmaDebugLog"`
	ZohoDebugLog           AppDebugConfig `yaml:"zohoDebugLog"`
}

// AppDebugConfig represents the debug configuration for a specific application.
type AppDebugConfig struct {
	Enabled             bool `yaml:"enabled"`
	EnableAll           bool `yaml:"enableAll"`
	SamlDebugLog        bool `yaml:"samlDebugLog"`
	CookieDebugLog      bool `yaml:"cookieDebugLog"`
	RestrictionDebugLog bool `yaml:"restrictionDebugLog"`
	CasbDebugLog        bool `yaml:"casbDebugLog"`
	SsoDebugLog         bool `yaml:"ssoDebugLog"`
	MultiStaffDebugLog  bool `yaml:"multiStaffDebugLog"`
	ResponseDebugLog    bool `yaml:"responseDebugLog"`
	RequestDebugLog     bool `yaml:"requestDebugLog"`
	EncryptionDebugLog  bool `yaml:"encryptionDebugLog"`
	DecryptionDebugLog  bool `yaml:"decryptionDebugLog"`
	JwtDebugLog         bool `yaml:"jwtDebugLog"`
	MongoDebugLog       bool `yaml:"mongoDebugLog"`
	ProxyDebugLog       bool `yaml:"proxyDebugLog"`
}

// RetrieveLoggingConfig loads the logging configuration
func RetrieveLoggingConfig() *LoggingConfig {
	if loggingConfig == nil {
		loggingConfig = &LoggingConfig{}
		err := viper.UnmarshalKey("logging", loggingConfig)
		if err != nil {
			log.Println("Error reading logging config:", err)
		}
	}
	return loggingConfig
}

// UpdateLoggingConfig updates a nested field in the logging configuration structure.
func UpdateLoggingConfig(keyPath string, value string) string {
	if loggingConfig == nil {
		RetrieveLoggingConfig()
	}
	// Trim spaces and validate the key path
	keyPath = strings.TrimSpace(keyPath)
	if keyPath == "" {
		return "Error: Key path cannot be empty"
	}
	keys := strings.Split(keyPath, ".")

	if len(keys) > 1 && strings.Contains(keys[0], "ApplicationDebugLog") && !loggingConfig.EnableDebugLog {
		return "Error: Application-specific logging can only be updated if EnableDebugLog is set to true."
	}
	return updateNestedField(loggingConfig, keys, value)
}

// updateNestedField navigates through the nested fields based on keys and updates the target field.
func updateNestedField(config interface{}, keys []string, value string) string {
	v := reflect.ValueOf(config)
	if v.Kind() == reflect.Ptr {
		v = v.Elem()
	}

	// Traverse through nested fields based on key path except the last key
	for _, key := range keys[:len(keys)-1] {
		field := v.FieldByName(key)
		if !field.IsValid() {
			return fmt.Sprintf("Invalid nested key: '%s'", key)
		}
		if field.Kind() == reflect.Ptr && field.IsNil() {
			field.Set(reflect.New(field.Type().Elem()))
		}
		if field.Kind() == reflect.Ptr || field.Kind() == reflect.Struct {
			v = field
			if v.Kind() == reflect.Ptr {
				v = v.Elem()
			}
		} else {
			return fmt.Sprintf("Invalid field type for key: '%s'", key)
		}
	}

	// Attempt to update the final field
	finalKey := keys[len(keys)-1]
	field := v.FieldByName(finalKey)
	if field.IsValid() && field.CanSet() {
		switch field.Kind() {
		case reflect.String:
			field.SetString(value)
		case reflect.Bool:
			// Parse the string to a boolean
			boolValue, err := parseBool(value)
			if err != nil {
				return fmt.Sprintf("Value '%s' cannot be converted to boolean: %v", value, err)
			}
			field.SetBool(boolValue)
		default:
			return fmt.Sprintf("Field '%s' is not a string or boolean", strings.Join(keys, "."))
		}
		return fmt.Sprintf("Successfully updated '%s' to '%v'", finalKey, value)
	}
	return fmt.Sprintf("Field '%s' cannot be set. Ensure it exists and is settable.", strings.Join(keys, "."))
}

// parseBool converts a string to a boolean value (true or false).
func parseBool(value string) (bool, error) {
	switch strings.ToLower(value) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean string")
	}
}
