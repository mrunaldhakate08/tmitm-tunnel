package _tester

import (
	"fmt"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/loggerUtility"
	"mitmproxy-go/unitTestUtility"
	"reflect"
	"strings"
)

func utilsTester() unitTestUtility.TestResult {

	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("Debug Logging", FilePath, PackageName)

	for i := 0; i < len(testCases); i++ {

		appConfigField := strings.ToUpper(string(testCases[i].appName[0])) + testCases[i].appName[1:] + "DebugLog"
		flowField := testCases[i].flowType + "DebugLog"

		if !envConfig.RetrieveLoggingConfig().EnableDebugLog {
			envConfig.UpdateLoggingConfig("EnableDebugLog", "true")
		}

		appDebugLogValue := reflect.ValueOf(envConfig.RetrieveLoggingConfig().ApplicationDebugLog)
		targetField := appDebugLogValue.FieldByName(appConfigField)

		if targetField.IsValid() {
			enabledField := targetField.FieldByName("Enabled")
			if enabledField.IsValid() && !enabledField.Bool() {
				envConfig.UpdateLoggingConfig("ApplicationDebugLog."+appConfigField+".Enabled", "true")
			}
		} else {
			fmt.Printf("Field %s not found\n", appConfigField)
			continue
		}

		envConfig.UpdateLoggingConfig("ApplicationDebugLog."+appConfigField+"."+flowField, "true")

		testCases[i].testReceivedOutput = loggerUtility.IsLoggingEnabledForAppAndFlow(testCases[i].appName, testCases[i].flowType)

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

func validateTestResults(resultExpected bool, resultReceived bool) bool {
	return resultExpected == resultReceived
}
