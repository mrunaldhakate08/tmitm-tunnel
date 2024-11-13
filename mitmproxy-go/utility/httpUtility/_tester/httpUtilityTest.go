package _tester

import (
	"fmt"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/unitTestUtility"
	"reflect"
	"strings"
)

func httpUtilityTester() unitTestUtility.TestResult {
	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("Debug Logging", FilePath, PackageName)

	// Retrieve logging configuration and ensure EnableDebugLog is true
	if !envConfig.RetrieveLoggingConfig().EnableDebugLog {
		envConfig.UpdateLoggingConfig("EnableDebugLog", "true")
	}

	// Iterate over each test case
	for i := 0; i < len(testCases); i++ {
		// Split keyPath to get individual fields
		keyPathParts := strings.Split(testCases[i].keyPath, ".")

		// Check if this is an application-specific debug configuration
		if len(keyPathParts) > 1 && strings.HasPrefix(testCases[i].keyPath, "ApplicationDebugLog") {
			// Create a new slice to avoid modifying keyPathParts
			enabledFieldPath := append([]string{}, keyPathParts[:len(keyPathParts)-1]...)
			enabledFieldPath = append(enabledFieldPath, "Enabled")

			enabled, fieldExists := getFieldValue(envConfig.RetrieveLoggingConfig(), enabledFieldPath)

			// If the field doesn't exist or is false, set it to true
			if !fieldExists || !enabled {
				envConfig.UpdateLoggingConfig(strings.Join(enabledFieldPath, "."), "true")
			}
		}

		// Update the actual field based on the keyPath from test cases
		envConfig.UpdateLoggingConfig(testCases[i].keyPath, testCases[i].value)

		// Retrieve the updated value and check field existence
		testReceivedOutput, fieldExists := getFieldValue(envConfig.RetrieveLoggingConfig(), keyPathParts)

		if !fieldExists {
			fmt.Printf("Field not found: %s\n", testCases[i].keyPath)
			testReceivedOutput = false
		}

		// Validate the test result
		if validateTestResults(testCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount++
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, testCases[i].description, PackageName, FilePath, testCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, testCases[i].description, PackageName, FilePath, testCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount++
		}
	}

	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}

func getFieldValue(v interface{}, keys []string) (bool, bool) {
	val := reflect.ValueOf(v)

	// Ensure the value passed is a pointer to a struct
	if val.Kind() == reflect.Ptr {
		val = val.Elem()
	} else {
		fmt.Println("Error: Passed value is not a pointer to a struct.")
		return false, false
	}

	// Loop over the keys and traverse the nested fields
	for _, key := range keys {
		if val.Kind() != reflect.Struct {
			fmt.Printf("Error: Expected struct but found %s at key '%s'\n", val.Kind(), key)
			return false, false
		}

		// Access the field by name dynamically
		val = val.FieldByName(key)
		if !val.IsValid() {
			fmt.Printf("Error: Field '%s' not found in struct\n", key)
			return false, false
		}
	}

	// Check if the final field is a boolean and return its value if so
	if val.Kind() == reflect.Bool {
		return val.Bool(), true
	}

	// If the final field is not a boolean, return false
	fmt.Printf("Error: Expected bool but found %s\n", val.Kind())
	return false, false
}

func validateTestResults(resultExpected bool, resultReceived bool) bool {
	return resultExpected == resultReceived
}
