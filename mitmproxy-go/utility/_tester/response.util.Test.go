package _tester

import (
	"fmt"
	"mitmproxy-go/unitTestUtility"
	"mitmproxy-go/utility"
	"reflect"
)

func responseUtilityTester() unitTestUtility.TestResult {

	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("Response Utility", FilePath, PackageName)
	for i := 0; i < len(readFileAsStringTestCases); i++ {

		testReceivedOutput, err := utility.DecodeResponseBody(decodeResponseBodyTestCases[i].flow, decodeResponseBodyTestCases[i].headerInfo, decodeResponseBodyTestCases[i].uuid, decodeResponseBodyTestCases[i].rcuid)

		if validateTestResults(decodeResponseBodyTestCases[i].testExpectedOutput, testReceivedOutput) && err == nil {
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, decodeResponseBodyTestCases[i].description, PackageName, FilePath, decodeResponseBodyTestCases[i].testExpectedOutput, testReceivedOutput)
			passedCaseCount += 1
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, decodeResponseBodyTestCases[i].description, PackageName, FilePath, decodeResponseBodyTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}

func validateTestResults(resultExpected any, resultReceived any) bool {
	return reflect.DeepEqual(resultExpected, resultReceived)
}
