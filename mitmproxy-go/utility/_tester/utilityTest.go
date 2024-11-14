package _tester

import (
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/unitTestUtility"
	"mitmproxy-go/utility"
	"net/http"
)

func utilityTester() unitTestUtility.TestResult {

	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("Utility", FilePath, PackageName)

	for i := 0; i < len(getUserEmailTestCases); i++ {

		testReceivedOutput := utility.GetUserEmail(getUserEmailTestCases[i].input.(*http.Request))

		if validateTestResults(getUserEmailTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, getUserEmailTestCases[i].description, PackageName, FilePath, getUserEmailTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, getUserEmailTestCases[i].description, PackageName, FilePath, getUserEmailTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}

	}

	for i := 0; i < len(getClientIpTestCases); i++ {

		testReceivedOutput := utility.GetClientIp(getClientIpTestCases[i].input.(*proxy.Flow))

		if validateTestResults(getClientIpTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, getClientIpTestCases[i].description, PackageName, FilePath, getClientIpTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, getClientIpTestCases[i].description, PackageName, FilePath, getClientIpTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(parseCookieStringTestCases); i++ {

		testReceivedOutput := utility.ParseCookieString(parseCookieStringTestCases[i].input.(string))

		if testReceivedOutput == nil && parseCookieStringTestCases[i].testExpectedOutput == nil {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, parseCookieStringTestCases[i].description, PackageName, FilePath, parseCookieStringTestCases[i].testExpectedOutput, testReceivedOutput)
		} else if validateTestResults(parseCookieStringTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, parseCookieStringTestCases[i].description, PackageName, FilePath, parseCookieStringTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, parseCookieStringTestCases[i].description, PackageName, FilePath, parseCookieStringTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(buildCookieStringTestCases); i++ {

		testReceivedOutput := utility.BuildCookieString(buildCookieStringTestCases[i].input.(map[string]string))

		if validateTestResults(buildCookieStringTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, buildCookieStringTestCases[i].description, PackageName, FilePath, buildCookieStringTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, buildCookieStringTestCases[i].description, PackageName, FilePath, buildCookieStringTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}

	}

	for i := 0; i < len(convertStringToObjectIdTestCases); i++ {

		testReceivedOutput := utility.ConvertStringToObjectId(convertStringToObjectIdTestCases[i].input.(string))

		if validateTestResults(convertStringToObjectIdTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, convertStringToObjectIdTestCases[i].description, PackageName, FilePath, convertStringToObjectIdTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, convertStringToObjectIdTestCases[i].description, PackageName, FilePath, convertStringToObjectIdTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}

	}

	for i := 0; i < len(updateQueryParamTestCases); i++ {
		// Call the function with the appropriate test case inputs
		testReceivedOutput, success := utility.UpdateQueryParam(updateQueryParamTestCases[i].inputEncodedStr, updateQueryParamTestCases[i].key, updateQueryParamTestCases[i].newValue, updateQueryParamTestCases[i].uuid, updateQueryParamTestCases[i].rcuid)

		// Sort query parameters for comparison (if needed)
		expectedSorted := SortQueryParams(updateQueryParamTestCases[i].testExpectedOutput)
		receivedSorted := SortQueryParams(testReceivedOutput)

		// Check if we expect a successful operation and compare the results
		if success && validateTestResults(expectedSorted, receivedSorted) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, updateQueryParamTestCases[i].description, PackageName, FilePath, updateQueryParamTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			// Handle the case where the update fails (nil or empty string is returned)
			// We expect success to be false for certain cases like invalid query, key not found, etc.
			if !success && testReceivedOutput == "" {
				// Check if an empty string is expected as the result
				if validateTestResults(updateQueryParamTestCases[i].testExpectedOutput, testReceivedOutput) {
					passedCaseCount += 1
					unitTestUtility.DisplayTestCaseResult(true, i+1)
					unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, updateQueryParamTestCases[i].description, PackageName, FilePath, updateQueryParamTestCases[i].testExpectedOutput, testReceivedOutput)
				} else {
					failedCaseCount += 1
					unitTestUtility.DisplayTestCaseResult(false, i+1)
					unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, updateQueryParamTestCases[i].description, PackageName, FilePath, updateQueryParamTestCases[i].testExpectedOutput, testReceivedOutput)
				}
			} else {
				// If the output is not empty and success is true, it's a valid case
				failedCaseCount += 1
				unitTestUtility.DisplayTestCaseResult(false, i+1)
				unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, updateQueryParamTestCases[i].description, PackageName, FilePath, updateQueryParamTestCases[i].testExpectedOutput, testReceivedOutput)
			}
		}
	}

	for i := 0; i < len(getQueryParamTestCases); i++ {
		testReceivedOutput, testReceivedStatus := utility.GetQueryParam(
			getQueryParamTestCases[i].inputEncodedStr,
			getQueryParamTestCases[i].key,
			getQueryParamTestCases[i].uuid,
			getQueryParamTestCases[i].rcuid,
		)

		if validateTestResults(getQueryParamTestCases[i].testExpectedOutput, testReceivedOutput) && getQueryParamTestCases[i].testExpectedStatus == testReceivedStatus {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, getQueryParamTestCases[i].description, PackageName, FilePath, getQueryParamTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, getQueryParamTestCases[i].description, PackageName, FilePath, getQueryParamTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(convertToShopifyNonPlusProxyTestCases); i++ {

		testReceivedOutput := utility.ConvertToShopifyNonPlusProxiesStruct(convertToShopifyNonPlusProxyTestCases[i].inputData)

		if validateTestResults(convertToShopifyNonPlusProxyTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, convertToShopifyNonPlusProxyTestCases[i].description, PackageName, FilePath, convertToShopifyNonPlusProxyTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, convertToShopifyNonPlusProxyTestCases[i].description, PackageName, FilePath, convertToShopifyNonPlusProxyTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(convertToCustomerStructTestCases); i++ {

		testReceivedOutput := utility.ConvertToCustomerStruct(convertToCustomerStructTestCases[i].inputBSONData)

		if validateTestResults(convertToCustomerStructTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, convertToCustomerStructTestCases[i].description, PackageName, FilePath, convertToCustomerStructTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, convertToCustomerStructTestCases[i].description, PackageName, FilePath, convertToCustomerStructTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(convertToShopifyNonPlusGroupsStructTestCases); i++ {

		testReceivedOutput := utility.ConvertToShopifyNonPlusGroupsStruct(convertToShopifyNonPlusGroupsStructTestCases[i].inputBSONData)

		if validateTestResults(convertToShopifyNonPlusGroupsStructTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, convertToShopifyNonPlusGroupsStructTestCases[i].description, PackageName, FilePath, convertToShopifyNonPlusGroupsStructTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, convertToShopifyNonPlusGroupsStructTestCases[i].description, PackageName, FilePath, convertToShopifyNonPlusGroupsStructTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(replaceErrorContextValuesInTemplateTestCases); i++ {

		testReceivedOutput := utility.ReplaceErrorContextValuesInTemplate(replaceErrorContextValuesInTemplateTestCases[i].inputTemplateString, replaceErrorContextValuesInTemplateTestCases[i].errContextMap, replaceErrorContextValuesInTemplateTestCases[i].uuid, replaceErrorContextValuesInTemplateTestCases[i].rcuid)

		if validateTestResults(replaceErrorContextValuesInTemplateTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, replaceErrorContextValuesInTemplateTestCases[i].description, PackageName, FilePath, replaceErrorContextValuesInTemplateTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, replaceErrorContextValuesInTemplateTestCases[i].description, PackageName, FilePath, replaceErrorContextValuesInTemplateTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(extractNonceFromCSPTestCases); i++ {

		testReceivedOutput, err := utility.ExtractNonceFromCSP(extractNonceFromCSPTestCases[i].input.(string))

		if err != nil && extractNonceFromCSPTestCases[i].testExpectedOutput == "" {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, extractNonceFromCSPTestCases[i].description, PackageName, FilePath, extractNonceFromCSPTestCases[i].testExpectedOutput, testReceivedOutput)
		} else if validateTestResults(extractNonceFromCSPTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, extractNonceFromCSPTestCases[i].description, PackageName, FilePath, extractNonceFromCSPTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, extractNonceFromCSPTestCases[i].description, PackageName, FilePath, extractNonceFromCSPTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(readFileAsStringTestCases); i++ {

		testReceivedOutput, err := utility.ReadFileAsString(readFileAsStringTestCases[i].input.(string))

		if testReceivedOutput == "" && err != nil {
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, readFileAsStringTestCases[i].description, PackageName, FilePath, readFileAsStringTestCases[i].testExpectedOutput, testReceivedOutput)
			passedCaseCount += 1
		} else if validateTestResults(readFileAsStringTestCases[i].testExpectedOutput, testReceivedOutput) && err == nil {
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, readFileAsStringTestCases[i].description, PackageName, FilePath, readFileAsStringTestCases[i].testExpectedOutput, testReceivedOutput)
			passedCaseCount += 1
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, readFileAsStringTestCases[i].description, PackageName, FilePath, readFileAsStringTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}

// func validateTestResults(resultExpected any, resultReceived any) bool {
// 	return reflect.DeepEqual(resultExpected, resultReceived)
// }
