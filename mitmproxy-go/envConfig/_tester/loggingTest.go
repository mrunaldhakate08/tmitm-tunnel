package _tester

import (
	"fmt"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/unitTestUtility"
	"reflect"
	"strings"
)

func loggingTester() unitTestUtility.TestResult {

	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("Debug Logging", FilePath, PackageName)

	if !envConfig.RetrieveLoggingConfig().EnableDebugLog {
		envConfig.UpdateLoggingConfig("EnableDebugLog", "true")
	}

	for i := 0; i < len(testCases); i++ {

		// Split keyPath to get individual fields
		keyPathParts := strings.Split(testCases[i].keyPath, ".")
		loggingConfig := envConfig.RetrieveLoggingConfig()

		// Check if this is an application-specific debug configuration
		if len(keyPathParts) > 1 && strings.HasPrefix(testCases[i].keyPath, "ApplicationDebugLog") {
			// Ensure the relevant "Enabled" field for the application-specific setting is true
			enabledFieldPath := append(keyPathParts[:len(keyPathParts)-1], "Enabled")
			// fmt.Println(enabledFieldPath)
			if !getFieldValue(loggingConfig, enabledFieldPath) {
				envConfig.UpdateLoggingConfig(strings.Join(enabledFieldPath, "."), "true")
			}
			envConfig.UpdateLoggingConfig(testCases[i].keyPath, testCases[i].value)

		}

		loggingConfig = envConfig.RetrieveLoggingConfig()

		// Retrieve the updated value to confirm the update
		testCases[i].testReceivedOutput = getFieldValue(loggingConfig, keyPathParts)

		if validateTestResults(testCases[i].testExpectedOutput, testCases[i].testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, testCases[i].description, PackageName, FilePath, testCases[i].testExpectedOutput, testCases[i].testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, testCases[i].description, PackageName, FilePath, testCases[i].testExpectedOutput, testCases[i].testReceivedOutput)
			failedCaseCount += 1
		}

	}
	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}

func getFieldValue(v interface{}, keys []string) bool {
	val := reflect.ValueOf(v)
	for _, key := range keys {
		// Dereference pointer if necessary
		if val.Kind() == reflect.Ptr {
			val = val.Elem()
		}

		// Ensure the current value is a struct before accessing fields
		if val.Kind() != reflect.Struct {
			return false
		}

		// Access the field by name
		val = val.FieldByName(key)
		if !val.IsValid() {
			return false
		}
	}

	// Final field should be a boolean
	if val.Kind() == reflect.Bool {
		return val.Bool()
	}

	return false
}

func validateTestResults(resultExpected bool, resultReceived bool) bool {
	return resultExpected == resultReceived
}
