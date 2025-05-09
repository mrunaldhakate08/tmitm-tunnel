package _tester

import (
	"fmt"
	"mitmproxy-go/applications/zoho"
	"mitmproxy-go/unitTestUtility"
)

func zohopackageTester() unitTestUtility.TestResult {
	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)
	unitTestUtility.DisplayCurrentTestCasePackageDetails("Zoho Package Test Cases", PackagePath, PackageName)
	for testName, cases := range testCases {
		unitTestUtility.DisplayCurrentTestCasePackageDetails(testName, PackagePath, "Zoho")
		for i, testCase := range cases {
			var funcName string
			funcPath := unitTestUtility.GetRelativeWorkingDirectory() + "/applications/zoho/"
			initialInput := testCase.testInput
			initialTestName := testName
			switch testName {
			case "BaseControllerZoho":
				{
					funcName = "BaseControllerZoho(flow *proxy.Flow, webCycleType string)"
					funcPath += "baseController.go"
					testCase.testReceivedOutput.baseControllerReceived.flow = testCase.testInput.baseControllerInput.flow
					zoho.BaseControllerZoho(testCase.testReceivedOutput.baseControllerReceived.flow, testCase.testInput.baseControllerInput.webCycleType)
					if i == 1 {
						testName = "RequestHandlerZohoForHandleCASBRequest"
					} else {
						testName = "RequestHandlerZohoForSamlRequestModifier"
					}
				}
			case "SamlRequestModifierZoho":
				{
					funcName = "SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string)"
					funcPath += "casbFlow.go"
					zoho.SamlRequestModifier(testCase.testInput.samlRequestModifierInput.flow, testCase.testInput.samlRequestModifierInput.uuid, testCase.testInput.samlRequestModifierInput.rcuid)
					testCase.testReceivedOutput.samlRequestModifierReceived.flow = testCase.testInput.samlRequestModifierInput.flow
				}
			case "ResponseCASBHandler":
				{
					funcName = "HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
					funcPath += "casbFlow.go"
					zoho.HandleCASBResponse(testCase.testInput.handleCasbResponse.flow, testCase.testInput.handleCasbResponse.jwtToken, testCase.testInput.handleCasbResponse.uuid, testCase.testInput.handleCasbResponse.rcuid)
					testCase.testReceivedOutput.handleCasbResponse.flow = testCase.testInput.handleCasbResponse.flow
				}
			default:
				{
					continue
				}
			}
			// Check if flow and webCycleType have the expected values after execution
			if validateTestResults(testCase.testExpectedOutput, testCase.testReceivedOutput, testName) {
				passedCaseCount++
				unitTestUtility.DisplayTestCaseResult(true, i+1)
				unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, testCase.description, PackageName, funcPath, funcName, initialInput, testCase.testExpectedOutput, testCase.testReceivedOutput)
			} else {
				failedCaseCount++
				unitTestUtility.DisplayTestCaseResult(false, i+1)
				unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, testCase.description, PackageName, funcPath, funcName, initialInput, testCase.testExpectedOutput, testCase.testReceivedOutput)
			}
			testName = initialTestName
		}
	}
	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}

func validateTestResults(resultExpected OutputExpectedStructure, resultReceived OutputReceivedStructure, testName string) bool {
	switch testName {
	case "BaseControllerZoho":
		{
			return resultReceived.baseControllerReceived.flow.Request.Header.Get("MORCUID") != "" && resultReceived.baseControllerReceived.flow.Request.Header.Get("Mouuid-Set-Value") == "true" && resultReceived.baseControllerReceived.flow.Request.Header.Get("MOUUID") != ""
		}
	case "SamlRequestModifierZoho":
		{
			return string(resultReceived.samlRequestModifierReceived.flow.Request.Body) == string(resultExpected.samlRequestModifierExcepted.flow.Request.Body)
		}
	case "ResponseCASBHandler":
		{
			return string(resultReceived.handleCasbResponse.flow.Response.Body) == string(resultExpected.handleCasbResponse.flow.Response.Body)
		}
	case "RequestHandlerZohoForSamlRequestModifier":
		{
			return resultReceived.baseControllerReceived.flow.Request.Header.Get("Cookie") != resultExpected.baseControllerExpected.flow.Request.Header.Get("Cookie")
		}
	case "RequestHandlerZohoForHandleCASBRequest":
		{
			return string(resultReceived.baseControllerReceived.flow.Request.Body) == string(resultExpected.baseControllerExpected.flow.Request.Body)
		}
	}
	return true
}
