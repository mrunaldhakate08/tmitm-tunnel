package server_log_recorder

import (
	"encoding/json"
	"fmt"
	"mitmproxy-go/envConfig"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
)

type LogLevel string

const (
	DEBUG LogLevel = "DEBUG"
	INFO  LogLevel = "INFO"
	WARN  LogLevel = "WARN"
	ERROR LogLevel = "ERROR"
	FATAL LogLevel = "FATAL"
)

type LogEntry struct {
	RequestID    string    `json:"request_id"`
	Timestamp    time.Time `json:"timestamp"`
	Level        LogLevel  `json:"level"`
	Message      string    `json:"message"`
	Error        string    `json:"error,omitempty"`
	FileName     string    `json:"file_name"`
	PackageName  string    `json:"package_name"`
	FunctionName string    `json:"function_name"`
	LineNumber   int       `json:"line_number"`
}

type Logger struct {
	RequestID string
	minLevel  LogLevel
	mutex     sync.Mutex
	config    *envConfig.LoggerConfig
}

// Color functions
var (
	redColor    = color.New(color.FgRed, color.Bold)
	greenColor  = color.New(color.FgGreen)
	yellowColor = color.New(color.FgYellow)
	blueColor   = color.New(color.FgBlue)
	cyanColor   = color.New(color.FgCyan)
)

// Global logger instance
var globalLogger *Logger

// InitializeStructuredLogger initializes the structured logger with configuration
func InitializeStructuredLogger() {
	loggerConfig := envConfig.RetrieveLoggerConfig()

	globalLogger = &Logger{
		RequestID: "system",
		minLevel:  getLogLevelFromString(loggerConfig.Logger.Level),
		config:    loggerConfig,
	}

	fmt.Println("Structured logger initialized successfully")
}

// SetRequestID initializes the global logger with a request ID
func SetRequestID(requestID string) {
	if globalLogger == nil {
		InitializeStructuredLogger()
	}
	globalLogger.RequestID = requestID
}

func getLogLevelFromString(level string) LogLevel {
	switch strings.ToLower(level) {
	case "debug":
		return DEBUG
	case "info":
		return INFO
	case "warn", "warning":
		return WARN
	case "error":
		return ERROR
	case "fatal":
		return FATAL
	default:
		return INFO
	}
}

// SetMinLevel sets the minimum log level for this logger instance
func (l *Logger) SetMinLevel(level LogLevel) {
	l.minLevel = level
}

func getFrame(skipFrames int) runtime.Frame {
	// We need the frame at index skipFrames+2, since we never want runtime.Callers and getFrame
	targetFrameIndex := skipFrames + 2

	// Set size to targetFrameIndex+2 to ensure we have room for one more caller than we need
	programCounters := make([]uintptr, targetFrameIndex+2)
	n := runtime.Callers(0, programCounters)

	frame := runtime.Frame{Function: "unknown"}
	if n > 0 {
		frames := runtime.CallersFrames(programCounters[:n])
		for more, frameIndex := true, 0; more && frameIndex <= targetFrameIndex; frameIndex++ {
			var frameCandidate runtime.Frame
			frameCandidate, more = frames.Next()
			if frameIndex == targetFrameIndex {
				frame = frameCandidate
			}
		}
	}

	return frame
}

func getCaller(skip int) (fileName, packageName, funcName string, lineNumber int) {
	frame := getFrame(skip)

	if frame.Function == "unknown" {
		return "unknown", "unknown", "unknown", 0
	}

	fileName = extractFileName(frame.File)
	packageName, funcName = extractPackageAndFunction(frame.Function)
	lineNumber = frame.Line

	return fileName, packageName, funcName, lineNumber
}

func extractFileName(fullPath string) string {
	for i := len(fullPath) - 1; i >= 0; i-- {
		if fullPath[i] == '/' || fullPath[i] == '\\' {
			return fullPath[i+1:]
		}
	}
	return fullPath
}

func extractPackageAndFunction(fullFuncName string) (packageName, funcName string) {
	// Split by the last dot to separate package from function
	lastDot := strings.LastIndex(fullFuncName, ".")
	if lastDot == -1 {
		return "unknown", fullFuncName
	}

	packageName = fullFuncName[:lastDot]
	funcName = fullFuncName[lastDot+1:]

	// Remove path prefix from package name, keep only the actual package
	lastSlash := strings.LastIndex(packageName, "/")
	if lastSlash != -1 {
		packageName = packageName[lastSlash+1:]
	}

	return packageName, funcName
}

func (l *Logger) shouldLog(level LogLevel) bool {
	if l.config == nil {
		return true
	}

	// Check individual level flags from config first
	switch level {
	case DEBUG:
		if !l.config.Logger.EnableDebugLevel {
			return false
		}
	case INFO:
		if !l.config.Logger.EnableInfoLevel {
			return false
		}
	case WARN:
		// WARN level is always enabled if not explicitly disabled
		// You can add a specific flag for WARN if needed
		return true
	case ERROR:
		if !l.config.Logger.EnableErrorLevel {
			return false
		}
	case FATAL:
		// FATAL logs are always enabled
		return true
	}

	// Check minimum level from config
	configMinLevel := getLogLevelFromString(l.config.Logger.Level)
	levelOrder := map[LogLevel]int{
		DEBUG: 0,
		INFO:  1,
		WARN:  2,
		ERROR: 3,
		FATAL: 4,
	}

	return levelOrder[level] >= levelOrder[configMinLevel]
}

func (l *Logger) createLogEntry(level LogLevel, message string, err error, skip int) LogEntry {
	fileName, packageName, funcName, lineNumber := getCaller(skip)

	var timestamp time.Time
	timestamp = time.Now()

	entry := LogEntry{
		RequestID:    l.RequestID,
		Timestamp:    timestamp,
		Level:        level,
		Message:      message,
		FileName:     fileName,
		PackageName:  packageName,
		FunctionName: funcName,
		LineNumber:   lineNumber,
	}

	if err != nil {
		stackTrace := getStackTrace(skip)
		entry.Error = fmt.Sprintf("%s\nStack Trace:\n%s", err.Error(), stackTrace)
	}

	return entry
}

func (l *Logger) output(entry LogEntry) {
	l.mutex.Lock()
	defer l.mutex.Unlock()

	// Check if console logging is enabled from config
	if l.config != nil && !l.config.Logger.EnableConsoleLogging {
		return
	}

	// Check if file logging is enabled from config
	// if l.config != nil && l.config.Logger.EnableFileLogging {
	// 	// TODO: Implement file logging
	// }

	// Format output based on configuration
	var output string

	// Add color formatting if enabled in config
	if l.config != nil && l.config.Logger.ColorOutput {
		var colorFunc func(a ...interface{}) string
		switch entry.Level {
		case DEBUG:
			colorFunc = cyanColor.Sprint
		case INFO:
			colorFunc = greenColor.Sprint
		case WARN:
			colorFunc = yellowColor.Sprint
		case ERROR, FATAL:
			colorFunc = redColor.Sprint
		default:
			colorFunc = func(a ...interface{}) string { return fmt.Sprint(a...) }
		}

		// Create a colored version for console output using the converted format
		timestamp := entry.Timestamp.Format("2006-01-02 15:04:05")

		output = fmt.Sprintf("%s %s [%s] %s => %s => %s:%d | %s",
			timestamp,
			colorFunc(fmt.Sprintf("[%s]", entry.Level)),
			entry.RequestID,
			entry.PackageName,
			entry.FunctionName,
			entry.FileName,
			entry.LineNumber,
			entry.Message,
		)

		if entry.Error != "" {
			output += fmt.Sprintf(" | Error: %s", colorFunc(entry.Error))
		}
	} else {
		// Use JSON format for structured logging
		entry.Timestamp = entry.Timestamp.UTC() // Ensure consistent timestamp format
		jsonData, err := json.Marshal(entry)
		if err != nil {
			fmt.Printf("Failed to marshal log entry: %v\n", err)
			return
		}
		output = string(jsonData)
	}

	// Output to appropriate stream
	if entry.Level == ERROR || entry.Level == FATAL {
		fmt.Fprintln(os.Stderr, output)
	} else {
		fmt.Println(output)
	}
}

func (l *Logger) log(level LogLevel, skip int, format string, args ...interface{}) {
	if !l.shouldLog(level) {
		return
	}

	message := fmt.Sprintf(format, args...)
	entry := l.createLogEntry(level, message, nil, skip)
	l.output(entry)
}

func (l *Logger) logWithError(level LogLevel, skip int, err error, format string, args ...interface{}) {
	if !l.shouldLog(level) {
		return
	}

	message := fmt.Sprintf(format, args...)
	entry := l.createLogEntry(level, message, err, skip)
	l.output(entry)

	if level == FATAL {
		os.Exit(1)
	}
}

// Logger instance methods
func (l *Logger) Debug(format string, args ...interface{}) {
	l.log(DEBUG, 3, format, args...)
}

func (l *Logger) Info(format string, args ...interface{}) {
	l.log(INFO, 3, format, args...)
}

func (l *Logger) Warn(format string, args ...interface{}) {
	l.log(WARN, 3, format, args...)
}

func (l *Logger) Error(format string, args ...interface{}) {
	l.log(ERROR, 3, format, args...)
}

func (l *Logger) ErrorWithErr(err error, format string, args ...interface{}) {
	l.logWithError(ERROR, 3, err, format, args...)
}

func (l *Logger) Fatal(format string, args ...interface{}) {
	l.logWithError(FATAL, 3, nil, format, args...)
}

func (l *Logger) FatalWithErr(err error, format string, args ...interface{}) {
	l.logWithError(FATAL, 4, err, format, args...)
}

// Global logger functions
func ensureGlobalLogger() {
	if globalLogger == nil {
		InitializeStructuredLogger()
	}
}

// Debug logs a debug message with printf-style formatting
func Debug(format string, args ...interface{}) {
	ensureGlobalLogger()
	globalLogger.log(DEBUG, 4, format, args...)
}

// Info logs an info message with printf-style formatting
func Info(format string, args ...interface{}) {
	ensureGlobalLogger()
	globalLogger.log(INFO, 4, format, args...)
}

// Warn logs a warning message with printf-style formatting
func Warn(format string, args ...interface{}) {
	ensureGlobalLogger()
	globalLogger.log(WARN, 4, format, args...)
}

// Error logs an error message with printf-style formatting
func Error(format string, args ...interface{}) {
	ensureGlobalLogger()
	globalLogger.log(ERROR, 4, format, args...)
}

// ErrorWithErr logs an error message with an error object
func ErrorWithErr(err error, format string, args ...interface{}) {
	ensureGlobalLogger()
	globalLogger.logWithError(ERROR, 4, err, format, args...)
}

// Fatal logs a fatal message and exits the program
func Fatal(format string, args ...interface{}) {
	ensureGlobalLogger()
	globalLogger.logWithError(FATAL, 4, nil, format, args...)
}

// FatalWithErr logs a fatal message with an error object and exits the program
func FatalWithErr(err error, format string, args ...interface{}) {
	ensureGlobalLogger()
	globalLogger.logWithError(FATAL, 4, err, format, args...)
}

func getStackTrace(skip int) string {
	var stackTrace strings.Builder

	// Get program counters for the stack trace
	programCounters := make([]uintptr, 32) // Reasonable stack depth
	n := runtime.Callers(skip, programCounters)

	if n > 0 {
		frames := runtime.CallersFrames(programCounters[:n])
		for {
			frame, more := frames.Next()
			stackTrace.WriteString(fmt.Sprintf("%s:%d - %s\n", frame.File, frame.Line, frame.Function))
			if !more {
				break
			}
		}
	}

	return stackTrace.String()
}
