package envConfig

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/spf13/viper"
)

var loggerConfig *LoggerConfig

type LoggerConfig struct {
	Logger LoggerSettings `yaml:"logger"`
}

type LoggerSettings struct {
	EnableDebugLevel     bool `yaml:"enabledebuglevel"`
	EnableInfoLevel      bool `yaml:"enableinfolevel"`
	EnableWarningLevel   bool `yaml:"enablewarninglevel"`
	EnableErrorLevel     bool `yaml:"enableerrorlevel"`
	EnableConsoleLogging bool `yaml:"enableconsolelogging"`
	ColorOutput          bool `yaml:"coloroutput"`
}

func RetrieveLoggerConfig() *LoggerConfig {
	if loggerConfig == nil {
		config := &LoggerConfig{}
		err := viper.UnmarshalKey("logger", &config.Logger)

		if err != nil {
			loggerConfig = &LoggerConfig{
				Logger: LoggerSettings{
					EnableDebugLevel:     false,
					EnableInfoLevel:      true,
					EnableWarningLevel:   false,
					EnableErrorLevel:     true,
					EnableConsoleLogging: true,
					ColorOutput:          true,
				},
			}
		} else {
			loggerConfig = config
		}
	}
	return loggerConfig
}

func UpdateLoggerConfig(key, value string) string {
	if loggerConfig == nil {
		RetrieveLoggerConfig()
	}

	var boolValue bool
	switch strings.ToLower(value) {
	case "true", "1", "yes", "on":
		boolValue = true
	case "false", "0", "no", "off":
		boolValue = false
	default:
		return fmt.Sprintf("Invalid value '%s'. Use true/false", value)
	}

	loggerValue := reflect.ValueOf(&loggerConfig.Logger).Elem()
	loggerType := loggerValue.Type()

	var fieldFound bool
	for i := 0; i < loggerValue.NumField(); i++ {
		field := loggerType.Field(i)
		if strings.EqualFold(field.Name, key) {
			if loggerValue.Field(i).CanSet() {
				loggerValue.Field(i).SetBool(boolValue)
				fieldFound = true
				break
			}
		}
	}

	if !fieldFound {
		return fmt.Sprintf("Unknown logger setting: %s", key)
	}

	return fmt.Sprintf("Successfully updated %s to %v", key, boolValue)
}

func RetrieveLoggerConfiguration() map[string]interface{} {
	config := RetrieveLoggerConfig()
	return map[string]interface{}{
		"enableDebugLevel":     config.Logger.EnableDebugLevel,
		"enableInfoLevel":      config.Logger.EnableInfoLevel,
		"enableWarningLevel":   config.Logger.EnableWarningLevel,
		"enableErrorLevel":     config.Logger.EnableErrorLevel,
		"enableConsoleLogging": config.Logger.EnableConsoleLogging,
		"colorOutput":          config.Logger.ColorOutput,
	}
}
