package envConfig

import (
	"github.com/spf13/viper"
)

var loggerConfig *LoggerConfig

type LoggerConfig struct {
	Logger LoggerSettings `yaml:"logger"`
}

type LoggerSettings struct {
	Level string `yaml:"level"`
	EnableDebugLevel    bool `yaml:"enabledebuglevel"`
	EnableInfoLevel     bool `yaml:"enableinfolevel"`
	EnableWarningLevel  bool `yaml:"enablewarninglevel"`
	EnableErrorLevel    bool `yaml:"enableerrorlevel"`
	EnableConsoleLogging bool `yaml:"enableconsolelogging"`
	ColorOutput          bool `yaml:"coloroutput"`
}

func RetrieveLoggerConfig() *LoggerConfig {
	if loggerConfig == nil {
		config := &LoggerConfig{}
		
		err := viper.Unmarshal(config)
		
		if err != nil || config.Logger.Level == "" {
			loggerConfig = &LoggerConfig{
				Logger: LoggerSettings{
					Level:                 "info",
					EnableDebugLevel:      false,
					EnableInfoLevel:       true,
					EnableWarningLevel:    true,
					EnableErrorLevel:      true,
					EnableConsoleLogging:  true,
					ColorOutput:           true,
				},
			}
		} else {
			loggerConfig = config
		
			if loggerConfig.Logger.Level == "" {
				loggerConfig.Logger.Level = "info"
			}
		}
	}
	return loggerConfig
}