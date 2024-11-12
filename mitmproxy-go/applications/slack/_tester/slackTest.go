package _tester

import (
	"fmt"
	"mitmproxy-go/applications/slack"
	"mitmproxy-go/unitTestUtility"
)

func slackpackageTester() unitTestUtility.TestResult {
	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)
	unitTestUtility.DisplayCurrentTestCasePackageDetails("Slack Package Test Cases", PackagePath, PackageName)
	for testName, cases := range testCases {
		unitTestUtility.DisplayCurrentTestCasePackageDetails(testName, PackagePath, "Slack")
		for i, testCase := range cases {
			var funcName string
			funcPath := unitTestUtility.GetRelativeWorkingDirectory() + "/applications/slack/"
			initialInput := testCase.testInput
			initialTestName := testName
			switch testName {
			case "BaseControllerSlack":
				{
					funcName = "BaseControllerSlack(flow *proxy.Flow, webCycleType string)"
					funcPath += "baseController.go"
					testCase.testReceivedOutput.baseControllerReceived.flow = testCase.testInput.baseControllerInput.flow
					slack.BaseControllerSlack(testCase.testReceivedOutput.baseControllerReceived.flow, testCase.testInput.baseControllerInput.webCycleType)
					if i>0 {
						testName = "RequestHandlerSlack"
					}  
				}
			case "SamlRequestModifierSlack":
				{
					funcName = "SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string)"
					funcPath += "casbFlow.go"
					slack.SamlRequestModifier(testCase.testInput.samlRequestModifierInput.flow, testCase.testInput.samlRequestModifierInput.uuid, testCase.testInput.samlRequestModifierInput.rcuid)
					testCase.testReceivedOutput.samlRequestModifierReceived.flow = testCase.testInput.samlRequestModifierInput.flow
				}
			case "ResponseCASBHandler":
				{
					funcName = "HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
					funcPath += "casbFlow.go"
					slack.HandleCASBResponse(testCase.testInput.handleCasbResponse.flow, testCase.testInput.handleCasbResponse.jwtToken, testCase.testInput.handleCasbResponse.uuid, testCase.testInput.handleCasbResponse.rcuid)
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
	case "BaseControllerSlack":
		{
			return resultReceived.baseControllerReceived.flow.Request.Header.Get("MORCUID") != "" && resultReceived.baseControllerReceived.flow.Request.Header.Get("Mouuid-Set-Value") == "true" && resultReceived.baseControllerReceived.flow.Request.Header.Get("MOUUID") != ""
		}
	case "SamlRequestModifierSlack":
		{
			return string(resultReceived.samlRequestModifierReceived.flow.Request.Body) == string(resultExpected.samlRequestModifierExcepted.flow.Request.Body)
		}
	case "ResponseCASBHandler":
		{
			return string(resultReceived.handleCasbResponse.flow.Response.Body) == string(resultExpected.handleCasbResponse.flow.Response.Body)
		}
	case "RequestHandlerSlack":
		{
			return resultReceived.baseControllerReceived.flow.Response.Header.Get("Location") == resultExpected.baseControllerExpected.flow.Response.Header.Get("Location")
		}
	}
	return true
}
