package _tester

import (
	"fmt"
	"mitmproxy-go/applications/dropbox"
	"mitmproxy-go/unitTestUtility"
)

func dropboxpackageTester() unitTestUtility.TestResult {
	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)
	unitTestUtility.DisplayCurrentTestCasePackageDetails("Dropbox Package Test Cases", PackagePath, PackageName)
	for testName, cases := range testCases {
		unitTestUtility.DisplayCurrentTestCasePackageDetails(testName, PackagePath, "Dropbox")
		for i, testCase := range cases {
			var funcName string
			funcPath := unitTestUtility.GetRelativeWorkingDirectory() + "/applications/dropbox/"
			initialInput := testCase.testInput
			initialTestName := testName
			switch testName {
			case "BaseControllerDropbox":
				{
					funcName = "BaseControllerDropbox(flow *proxy.Flow, webCycleType string)"
					funcPath += "baseController.go"
					testCase.testReceivedOutput.baseControllerReceived.flow = testCase.testInput.baseControllerInput.flow
					dropbox.BaseControllerDropbox(testCase.testReceivedOutput.baseControllerReceived.flow, testCase.testInput.baseControllerInput.webCycleType)
					if i > 0 {
						testName = "RequestHandlerDropbox"
					}
				}
			case "SamlRequestModifierDropbox":
				{
					funcName = "SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string)"
					funcPath += "casbFlow.go"
					dropbox.SamlRequestModifier(testCase.testInput.samlRequestModifierInput.flow, testCase.testInput.samlRequestModifierInput.uuid, testCase.testInput.samlRequestModifierInput.rcuid)
					testCase.testReceivedOutput.samlRequestModifierReceived.flow = testCase.testInput.samlRequestModifierInput.flow
				}
			case "ResponseCASBHandler":
				{
					funcName = "HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
					funcPath += "casbFlow.go"
					dropbox.HandleCASBResponse(testCase.testInput.handleCasbResponse.flow, testCase.testInput.handleCasbResponse.jwtToken, testCase.testInput.handleCasbResponse.uuid, testCase.testInput.handleCasbResponse.rcuid)
					testCase.testReceivedOutput.handleCasbResponse.flow = testCase.testInput.handleCasbResponse.flow
				}
			case "ApplicationSelector":
				{
					funcName = "SelectApplication(flow *proxy.Flow)"
					funcPath += "utils.go"
					selector := dropbox.DropboxApplicationSelector{}
					testCase.testReceivedOutput.applicationSelectorReceived.appName = selector.SelectApplication(testCase.testInput.applicationSelectorInput.flow)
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
	case "BaseControllerDropbox":
		{
			return resultReceived.baseControllerReceived.flow.Request.Header.Get("MORCUID") != "" && resultReceived.baseControllerReceived.flow.Request.Header.Get("Mouuid-Set-Value") == "true" && resultReceived.baseControllerReceived.flow.Request.Header.Get("MOUUID") != ""
		}
	case "SamlRequestModifierDropbox":
		{
			return string(resultReceived.samlRequestModifierReceived.flow.Request.Body) == string(resultExpected.samlRequestModifierExcepted.flow.Request.Body)
		}
	case "ResponseCASBHandler":
		{
			return string(resultReceived.handleCasbResponse.flow.Response.Body) == string(resultExpected.handleCasbResponse.flow.Response.Body)
		}
	case "RequestHandlerDropbox":
		{
			return resultReceived.baseControllerReceived.flow.Response.Header.Get("Location") == resultExpected.baseControllerExpected.flow.Response.Header.Get("Location")
		}
	case "ApplicationSelector":
		{
			return resultReceived.applicationSelectorReceived.appName == resultExpected.applicationSelectorExpected.appName
		}
	}
	return true
}
