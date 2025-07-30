package _tester

import (
	"agent-mitmproxy-go/unitTestUtility"
	"agent-mitmproxy-go/utility/httpUtility"
	"encoding/json"
	"fmt"
	"reflect"
)

func httpUtilityTester() unitTestUtility.TestResult {
	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("Http Utility", FilePath, PackageName)

	for i := 0; i < len(getRequestTestCases); i++ {

		testReceivedOutput, _ := httpUtility.GetRequest(getRequestTestCases[i].url, getRequestTestCases[i].query, getRequestTestCases[i].headers)

		// Validate the test result
		if getRequestTestCases[i].url == "" {
			passedCaseCount++
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, getRequestTestCases[i].description, PackageName, FilePath, FunctionNameGetRequest, getRequestTestCases[i].testInput, nil, nil)
			continue
		}
		if validateTestResults(getRequestTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount++
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, getRequestTestCases[i].description, PackageName, FilePath, FunctionNameGetRequest, getRequestTestCases[i].testInput, getRequestTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, getRequestTestCases[i].description, PackageName, FilePath, FunctionNameGetRequest, getRequestTestCases[i].testInput, getRequestTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount++
		}
	}

	for i := 0; i < len(postRequestTestCases); i++ {

		testReceivedOutput := httpUtility.PostRequest(postRequestTestCases[i].url, postRequestTestCases[i].payload, postRequestTestCases[i].headers)

		if validateTestResults(postRequestTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount++
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, postRequestTestCases[i].description, PackageName, FilePath, FunctionNamePostRequest, postRequestTestCases[i].testInput, postRequestTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, postRequestTestCases[i].description, PackageName, FilePath, FunctionNamePostRequest, postRequestTestCases[i].testInput, postRequestTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount++
		}
	}

	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}

func validateTestResults(resultExpected, resultReceived []byte) bool {
	var expectedMap, receivedMap map[string]interface{}

	if err := json.Unmarshal(resultExpected, &expectedMap); err != nil {
		return false
	}
	if err := json.Unmarshal(resultReceived, &receivedMap); err != nil {
		return false
	}

	return reflect.DeepEqual(expectedMap, receivedMap)
}
