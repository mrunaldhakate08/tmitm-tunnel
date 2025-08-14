package envConfig

import (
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
