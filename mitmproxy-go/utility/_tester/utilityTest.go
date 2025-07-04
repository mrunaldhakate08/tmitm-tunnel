package _tester

import (
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/unitTestUtility"
	"mitmproxy-go/utility"
	"reflect"
)

func utilityTester() unitTestUtility.TestResult {

	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("Utility", FilePath, PackageName)

	for i := 0; i < len(getClientIpTestCases); i++ {

		testReceivedOutput := utility.GetClientIp(getClientIpTestCases[i].input.(*proxy.Flow))

		if validateTestResultsForUtility(getClientIpTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, getClientIpTestCases[i].description, PackageName, FilePath, FunctionNameGetClientIp, getClientIpTestCases[i].input, getClientIpTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, getClientIpTestCases[i].description, PackageName, FilePath, FunctionNameGetClientIp, getClientIpTestCases[i].input, getClientIpTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(parseCookieStringTestCases); i++ {

		testReceivedOutput := utility.ParseCookieString(parseCookieStringTestCases[i].input.(string))

		if testReceivedOutput == nil && parseCookieStringTestCases[i].testExpectedOutput == nil {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, parseCookieStringTestCases[i].description, PackageName, FilePath, FunctionNameParseCookieString, parseCookieStringTestCases[i].input, parseCookieStringTestCases[i].testExpectedOutput, testReceivedOutput)
		} else if validateTestResultsForUtility(parseCookieStringTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, parseCookieStringTestCases[i].description, PackageName, FilePath, FunctionNameParseCookieString, parseCookieStringTestCases[i].input, parseCookieStringTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, parseCookieStringTestCases[i].description, PackageName, FilePath, FunctionNameParseCookieString, parseCookieStringTestCases[i].input, parseCookieStringTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(buildCookieStringTestCases); i++ {

		testReceivedOutput := utility.BuildCookieString(buildCookieStringTestCases[i].input.(map[string]string))

		if validateTestResultsForUtility(buildCookieStringTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, buildCookieStringTestCases[i].description, PackageName, FilePath, FunctionNameBuildCookieString, buildCookieStringTestCases[i].input, buildCookieStringTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, buildCookieStringTestCases[i].description, PackageName, FilePath, FunctionNameBuildCookieString, buildCookieStringTestCases[i].input, buildCookieStringTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}

	}

	for i := 0; i < len(convertStringToObjectIdTestCases); i++ {

		testReceivedOutput := utility.ConvertStringToObjectId(convertStringToObjectIdTestCases[i].input.(string))

		if validateTestResultsForUtility(convertStringToObjectIdTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, convertStringToObjectIdTestCases[i].description, PackageName, FilePath, FunctionNameConvertStringToObjectId, convertStringToObjectIdTestCases[i].input, convertStringToObjectIdTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, convertStringToObjectIdTestCases[i].description, PackageName, FilePath, FunctionNameConvertStringToObjectId, convertStringToObjectIdTestCases[i].input, convertStringToObjectIdTestCases[i].testExpectedOutput, testReceivedOutput)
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
		if success && validateTestResultsForUtility(expectedSorted, receivedSorted) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, updateQueryParamTestCases[i].description, PackageName, FilePath, FunctionNameUpdateQueryParam, updateQueryParamTestCases[i].testInput, updateQueryParamTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			// Handle the case where the update fails (nil or empty string is returned)
			// We expect success to be false for certain cases like invalid query, key not found, etc.
			if !success && testReceivedOutput == "" {
				// Check if an empty string is expected as the result
				if validateTestResultsForUtility(updateQueryParamTestCases[i].testExpectedOutput, testReceivedOutput) {
					passedCaseCount += 1
					unitTestUtility.DisplayTestCaseResult(true, i+1)
					unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, updateQueryParamTestCases[i].description, PackageName, FilePath, FunctionNameUpdateQueryParam, updateQueryParamTestCases[i].testInput, updateQueryParamTestCases[i].testExpectedOutput, testReceivedOutput)
				} else {
					failedCaseCount += 1
					unitTestUtility.DisplayTestCaseResult(false, i+1)
					unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, updateQueryParamTestCases[i].description, PackageName, FilePath, FunctionNameUpdateQueryParam, updateQueryParamTestCases[i].testInput, updateQueryParamTestCases[i].testExpectedOutput, testReceivedOutput)
				}
			} else {
				// If the output is not empty and success is true, it's a valid case
				failedCaseCount += 1
				unitTestUtility.DisplayTestCaseResult(false, i+1)
				unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, updateQueryParamTestCases[i].description, PackageName, FilePath, FunctionNameUpdateQueryParam, updateQueryParamTestCases[i].testInput, updateQueryParamTestCases[i].testExpectedOutput, testReceivedOutput)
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

		if validateTestResultsForUtility(getQueryParamTestCases[i].testExpectedOutput, testReceivedOutput) && getQueryParamTestCases[i].testExpectedStatus == testReceivedStatus {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, getQueryParamTestCases[i].description, PackageName, FilePath, FunctionNameGetQueryParam, getQueryParamTestCases[i].testInput, getQueryParamTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, getQueryParamTestCases[i].description, PackageName, FilePath, FunctionNameGetQueryParam, getQueryParamTestCases[i].testInput, getQueryParamTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(convertToShopifyNonPlusProxyTestCases); i++ {

		testReceivedOutput := utility.ConvertToShopifyNonPlusProxiesStruct(convertToShopifyNonPlusProxyTestCases[i].inputData)

		if validateTestResultsForUtility(convertToShopifyNonPlusProxyTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, convertToShopifyNonPlusProxyTestCases[i].description, PackageName, FilePath, FunctionNameConvertToShopifyNonPlusProxiesStruct, convertStringToObjectIdTestCases[i].input, convertToShopifyNonPlusProxyTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, convertToShopifyNonPlusProxyTestCases[i].description, PackageName, FilePath, FunctionNameConvertToShopifyNonPlusProxiesStruct, convertStringToObjectIdTestCases[i].input, convertToShopifyNonPlusProxyTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(convertToCustomerStructTestCases); i++ {

		testReceivedOutput := utility.ConvertToCustomerStruct(convertToCustomerStructTestCases[i].inputBSONData)

		if validateTestResultsForUtility(convertToCustomerStructTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, convertToCustomerStructTestCases[i].description, PackageName, FilePath, FunctionNameConvertToCustomerStruct, convertToCustomerStructTestCases[i].inputBSONData, convertToCustomerStructTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, convertToCustomerStructTestCases[i].description, PackageName, FilePath, FunctionNameConvertToCustomerStruct, convertToCustomerStructTestCases[i].inputBSONData, convertToCustomerStructTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(convertToShopifyNonPlusGroupsStructTestCases); i++ {

		testReceivedOutput := utility.ConvertToShopifyNonPlusGroupsStruct(convertToShopifyNonPlusGroupsStructTestCases[i].inputBSONData)

		if validateTestResultsForUtility(convertToShopifyNonPlusGroupsStructTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, convertToShopifyNonPlusGroupsStructTestCases[i].description, PackageName, FilePath, FunctionNameConvertToShopifyNonPlusGroupsStruct, convertToShopifyNonPlusGroupsStructTestCases[i].inputBSONData, convertToShopifyNonPlusGroupsStructTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, convertToShopifyNonPlusGroupsStructTestCases[i].description, PackageName, FilePath, FunctionNameConvertToShopifyNonPlusGroupsStruct, convertToShopifyNonPlusGroupsStructTestCases[i].inputBSONData, convertToShopifyNonPlusGroupsStructTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(replaceErrorContextValuesInTemplateTestCases); i++ {

		testReceivedOutput := utility.ReplaceErrorContextValuesInTemplate(replaceErrorContextValuesInTemplateTestCases[i].inputTemplateString, replaceErrorContextValuesInTemplateTestCases[i].errContextMap, replaceErrorContextValuesInTemplateTestCases[i].uuid, replaceErrorContextValuesInTemplateTestCases[i].rcuid)

		if validateTestResultsForUtility(replaceErrorContextValuesInTemplateTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, replaceErrorContextValuesInTemplateTestCases[i].description, PackageName, FilePath, FunctionNameReplaceErrorContextValuesInTemplate, replaceErrorContextValuesInTemplateTestCases[i].testInput, replaceErrorContextValuesInTemplateTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, replaceErrorContextValuesInTemplateTestCases[i].description, PackageName, FilePath, FunctionNameReplaceErrorContextValuesInTemplate, replaceErrorContextValuesInTemplateTestCases[i].testInput, replaceErrorContextValuesInTemplateTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(readFileAsStringTestCases); i++ {

		testReceivedOutput, err := utility.ReadFileAsString(readFileAsStringTestCases[i].input.(string))

		if testReceivedOutput == "" && err != nil {
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, readFileAsStringTestCases[i].description, PackageName, FilePath, FunctionNameReadFileAsString, readFileAsStringTestCases[i].input, readFileAsStringTestCases[i].testExpectedOutput, testReceivedOutput)
			passedCaseCount += 1
		} else if validateTestResultsForUtility(readFileAsStringTestCases[i].testExpectedOutput, testReceivedOutput) && err == nil {
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, readFileAsStringTestCases[i].description, PackageName, FilePath, FunctionNameReadFileAsString, readFileAsStringTestCases[i].input, readFileAsStringTestCases[i].testExpectedOutput, testReceivedOutput)
			passedCaseCount += 1
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, readFileAsStringTestCases[i].description, PackageName, FilePath, FunctionNameReadFileAsString, readFileAsStringTestCases[i].input, readFileAsStringTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}

func validateTestResultsForUtility(resultExpected any, resultReceived any) bool {
	return reflect.DeepEqual(resultExpected, resultReceived)
}
