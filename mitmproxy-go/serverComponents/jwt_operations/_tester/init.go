package _tester

import (
	"mitmproxy-go/unitTestUtility"
)

var (
	CasesPassed = 0
	CasesFailed = 0
)

var (
	NameJwtGeneration               = "Jwt Generation | Test Case - "
	NameJwtParsingAndValidation     = "Jwt Parsing & Validation | Test Case - "
	Pass                            = "Passed  ✔"
	Fail                            = "Failed  ✘"
	FilePathJwtGeneration           = unitTestUtility.GetRelativeWorkingDirectory() + "/serverComponents/jwt_operations/jwtGeneration.go"
	FilePathJwtParsingAndValidation = unitTestUtility.GetRelativeWorkingDirectory() + "/serverComponents/jwt_operations/jwtParsingAndValidation.go"
	PackageName                     = "jwt_operation"
	FunctionNameGenerateAccessJWT   = "func GenerateAccessJWT(tenantId string, applicationName string, googleGroupName string) string"
	FunctionNameParseJWTToken       = "func ParseJWTToken(tokenString string) (*ProxyToken, error) "
)

func init() {

	testResult := jwtParsingAndValidationTester()
	CasesPassed += testResult.PassedScore
	CasesFailed += testResult.FailedScore
}
