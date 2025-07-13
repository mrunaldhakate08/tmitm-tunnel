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

	for i := 0; i < len(decodeResponseBodyTestCases); i++ {

		testReceivedOutput, err := utility.DecodeResponseBody(decodeResponseBodyTestCases[i].flow, decodeResponseBodyTestCases[i].headerInfo, decodeResponseBodyTestCases[i].uuid, decodeResponseBodyTestCases[i].rcuid)

		if validateTestResultsForResponseUtil(decodeResponseBodyTestCases[i].testExpectedOutput, testReceivedOutput) && err == nil {
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, decodeResponseBodyTestCases[i].description, PackageName, FilePath, FunctionNameDecodeResponseBody, decodeResponseBodyTestCases[i].testInput, decodeResponseBodyTestCases[i].testExpectedOutput, testReceivedOutput)
			passedCaseCount += 1
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, decodeResponseBodyTestCases[i].description, PackageName, FilePath, FunctionNameDecodeResponseBody, decodeResponseBodyTestCases[i].testInput, decodeResponseBodyTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(reEncodeResponseBodyTestCases); i++ {

		utility.ReEncodeResponseBody(reEncodeResponseBodyTestCases[i].flow, reEncodeResponseBodyTestCases[i].responseBytes, reEncodeResponseBodyTestCases[i].headerInfo, reEncodeResponseBodyTestCases[i].uuid, reEncodeResponseBodyTestCases[i].rcuid)
		testReceivedOutput := reEncodeResponseBodyTestCases[i].flow.Response.Body
		actualErrorOccurred := (testReceivedOutput == nil)
		if validateTestResultsForResponseUtil(reEncodeResponseBodyTestCases[i].testExpectedOutput, testReceivedOutput) && reEncodeResponseBodyTestCases[i].expectedErrorOccurred == actualErrorOccurred {
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, reEncodeResponseBodyTestCases[i].description, PackageName, FilePath, FunctionNameReEncodeResponseBody, reEncodeResponseBodyTestCases[i].testInput, reEncodeResponseBodyTestCases[i].testExpectedOutput, testReceivedOutput)
			passedCaseCount += 1
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, reEncodeResponseBodyTestCases[i].description, PackageName, FilePath, FunctionNameReEncodeResponseBody, reEncodeResponseBodyTestCases[i].testInput, reEncodeResponseBodyTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(UpdateResponseBodyTestCases); i++ {

		utility.UpdateResponseBody(UpdateResponseBodyTestCases[i].flow, UpdateResponseBodyTestCases[i].encodedBytes, UpdateResponseBodyTestCases[i].contentLength, UpdateResponseBodyTestCases[i].uuid, UpdateResponseBodyTestCases[i].rcuid)

		testReceivedOutput := UpdateResponseBodyTestCases[i].flow.Response.Body
		testReceivedContentLength := *UpdateResponseBodyTestCases[i].contentLength

		if validateTestResultsForResponseUtil(UpdateResponseBodyTestCases[i].expectedBody, testReceivedOutput) &&
			(testReceivedContentLength == UpdateResponseBodyTestCases[i].expectedContentLength) {
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, UpdateResponseBodyTestCases[i].description, PackageName, FilePath, FunctionNameUpdateResponseBody, UpdateResponseBodyTestCases[i].testInput, UpdateResponseBodyTestCases[i].expectedBody, testReceivedOutput)
			passedCaseCount += 1
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, UpdateResponseBodyTestCases[i].description, PackageName, FilePath, FunctionNameUpdateResponseBody, UpdateResponseBodyTestCases[i].testInput, UpdateResponseBodyTestCases[i].expectedBody, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(UpdateContentLengthTestCases); i++ {

		utility.UpdateContentLength(UpdateContentLengthTestCases[i].flow, UpdateContentLengthTestCases[i].contentLength, UpdateContentLengthTestCases[i].uuid, UpdateContentLengthTestCases[i].rcuid)
		testReceivedOutput := UpdateContentLengthTestCases[i].flow.Response.Header.Get("content-length")

		if validateTestResultsForResponseUtil(UpdateContentLengthTestCases[i].testExpectedOutput, testReceivedOutput) {
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, UpdateContentLengthTestCases[i].description, PackageName, FilePath, FunctionNameUpdateContentLength, UpdateContentLengthTestCases[i].testInput, UpdateContentLengthTestCases[i].testExpectedOutput, testReceivedOutput)
			passedCaseCount += 1
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, UpdateContentLengthTestCases[i].description, PackageName, FilePath, FunctionNameUpdateContentLength, UpdateContentLengthTestCases[i].testInput, UpdateContentLengthTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}

func validateTestResultsForResponseUtil(resultExpected any, resultReceived any) bool {
	return reflect.DeepEqual(resultExpected, resultReceived)
}
