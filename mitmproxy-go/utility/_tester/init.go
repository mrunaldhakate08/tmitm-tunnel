package _tester

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serviceModels"
	"mitmproxy-go/unitTestUtility"
)

var (
	CasesPassed = 0
	CasesFailed = 0
)

var (
	Name                                             = "Utility | Test Case - "
	Pass                                             = "Passed  ✔"
	Fail                                             = "Failed  ✘"
	FilePath                                         = unitTestUtility.GetRelativeWorkingDirectory() + "/utility/utility.go"
	PackageName                                      = "utility"
	FunctionNameGetClientIp                          = "func GetClientIp(flow *proxy.Flow) string "
	FunctionNameParseCookieString                    = "func ParseCookieString(cookieString string) map[string]string"
	FunctionNameBuildCookieString                    = "func BuildCookieString(cookieMap map[string]string) string "
	FunctionNameConvertStringToObjectId              = "func ConvertStringToObjectId(objectId string) primitive.ObjectID"
	FunctionNameUpdateQueryParam                     = "func UpdateQueryParam(encodedStr, key, newValue string, uuid string, rcuid string) (string, bool)"
	FunctionNameGetQueryParam                        = "func GetQueryParam(encodedStr, key string, uuid string, rcuid string) (string, bool)"
	FunctionNameConvertToShopifyNonPlusProxiesStruct = "func ConvertToShopifyNonPlusProxiesStruct(data bson.M) *dbModels.ShopifyNonPlusProxy"
	FunctionNameConvertToCustomerStruct              = "func ConvertToCustomerStruct(data bson.M) dbModels.Customer"
	FunctionNameConvertToShopifyNonPlusGroupsStruct  = "func ConvertToShopifyNonPlusGroupsStruct(data bson.M) dbModels.ShopifyNonPlusGroup"
	FunctionNameReplaceErrorContextValuesInTemplate  = "func ReplaceErrorContextValuesInTemplate(templateString string, errContextMap map[string]string, uuid string, rcuid string) string "
	FunctionNameReadFileAsString                     = "func ReadFileAsString(filePath string) (string, error)"
	FunctionNameDecodeResponseBody                   = "func DecodeResponseBody(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, uuid string, rcuid string) ([]byte, error)"
	FunctionNameReEncodeResponseBody                 = "func ReEncodeResponseBody(flow *proxy.Flow, responseBytes []byte, headerInfo *serviceModels.HeaderInfo, uuid string, rcuid string)"
	FunctionNameUpdateResponseBody                   = "func UpdateResponseBody(flow *proxy.Flow, encodedBytes []byte, contentLength *int64, uuid string, rcuid string)"
	FunctionNameUpdateContentLength                  = "func UpdateContentLength(flow *proxy.Flow, contentLength *int64, uuid string, rcuid string)"
	FunctionNameGetApplicationNonce                  = "func GetApplicationNonce(flow *proxy.Flow, casbApp string, uuid string, rcuid string) string "
)

type testCasesStructure struct {
	input              any
	testExpectedOutput any
	description        string
}

type DecodeResponseBodyInputCaseStructure struct{
	flow               *proxy.Flow
	headerInfo         *serviceModels.HeaderInfo
	uuid               string
	rcuid              string
}

type ReEncodeResponseBodyInputCaseStructure struct {
	flow                  *proxy.Flow
	responseBytes         []byte
	headerInfo            *serviceModels.HeaderInfo
	uuid                  string
	rcuid                 string
}

type UpdateContentLengthInputCaseStructure struct {
	flow               *proxy.Flow
	contentLength      *int64
	uuid               string
	rcuid              string
}

type UpdateQueryParamInputCaseStructure struct {
	inputEncodedStr    string
	key                string
	newValue           string
	uuid               string
	rcuid              string
}

type GetQueryParamInputCaseStructure struct {
	inputEncodedStr    string
	key                string
	uuid               string
	rcuid              string
}

type ReplaceErrorContextValuesInTemplateInputCaseStructure struct {
	inputTemplateString string
	errContextMap       map[string]string
	uuid                string
	rcuid               string
}

type UpdateResponseBodyInputCaseStructure struct {
	flow                  *proxy.Flow
	encodedBytes          []byte
	contentLength         *int64
	uuid                  string
	rcuid                 string
}


func init() {

	testResult := responseUtilityTester()
	testResult = utilityTester()
	CasesPassed += testResult.PassedScore
	CasesFailed += testResult.FailedScore

}
