package _tester

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/unitTestUtility"
)

var (
	CasesPassed = 0
	CasesFailed = 0
)

var (
	NameConfluenceSpaceRestriction                 = "Confluence Space Restriction| Test Case - "
	NameJiraBoardAccessRestriction                 = "Jira Board Restriction | Test Case - "
	NameClipBoardRestriction                       = "Clip Board Restriction | Test Case - "
	NameCountryBasedRestriction                    = "Country Based Restriction | Test Case - "
	NameTimeBasedRestriction                       = "Time Based Restriction | Test Case - "
	NamePreventAccessFiles                         = "Prevent Access Files | Test Case - "
	NameOffice365CustomFeature                     = "Office365 Custom Feature | Test Case - "
	NameIpRestriction                              = "Ip Restriction | Test Case - "
	NameFileTypeBasedRestriction                   = "File Type Based Restriction | Test Case - "
	Pass                                           = "Passed  ✔"
	Fail                                           = "Failed  ✘"
	FilePathConfluenceSpaceRestriction             = unitTestUtility.GetRelativeWorkingDirectory() + "/serverComponents/restrictionFeatures/atlassianCustomFeature/confluenceSpaceRestriction.go"
	FilePathJiraBoardAccessRestriction             = unitTestUtility.GetRelativeWorkingDirectory() + "/serverComponents/restrictionFeatures/atlassianCustomFeature/jiraBoardRestriction.go"
	FilePathClipBoardRestriction                   = unitTestUtility.GetRelativeWorkingDirectory() + "/serverComponents/restrictionFeatures/clipboardRestriction/clipboardRestriction.go"
	FilePathCountryBasedRestriction                = unitTestUtility.GetRelativeWorkingDirectory() + "/serverComponents/restrictionFeatures/countryBasedRestriction/countryBasedRestriction.go"
	FilePathTimeBasedRestriction                   = unitTestUtility.GetRelativeWorkingDirectory() + "/serverComponents/restrictionFeatures/timeBasedRestriction/timeBasedRestirction.go"
	FilePathPreventAccessFiles                     = unitTestUtility.GetRelativeWorkingDirectory() + "/serverComponents/restrictionFeatures/preventAccessFiles/preventAccessFiles.go"
	FilePathOffice365CustomFeature                 = unitTestUtility.GetRelativeWorkingDirectory() + "/serverComponents/restrictionFeatures/office365CustomFeature/CopyAndDeleteFileRestriction.go"
	FilePathIpRestriction                          = unitTestUtility.GetRelativeWorkingDirectory() + "serverComponents/restrictionFeatures/ipRestriction/ipRestriction.go"
	FilePathFileTypeBasedRestriction               = unitTestUtility.GetRelativeWorkingDirectory() + "/serverComponents/restrictionFeatures/fileTypeBasedRestriction/fileTypeBasedRestriction.go"
	PackageNamePathConfluenceSpaceRestriction      = "atlassianCustomFeature"
	PackageNameJiraBoardAccessRestriction          = "atlassianCustomFeature"
	PackageNameClipBoardRestriction                = "clipboardRestriction"
	PackageNameCountryBasedRestriction             = "countryBasedRestriction"
	PackageNameTimeBasedRestriction                = "timeBasedRestriction"
	PackageNamePreventAccessFiles                  = "preventAccessFiles"
	PackageNameOffice365CustomFeature              = "office365CustomFeature"
	PackageNamemIpRestriction                      = "ipRestriction"
	PackageNameFileTypeBasedRestriction            = "fileTypeBasedRestriction"
	FunctionNameConfluenceSpaceAccessHandler       = "func ConfluenceSpaceAccessHandler(requestPath string, ConfluenceSpaceData jwtOperations.AtlassianConfluenceSpace, uuid string, rcuid string) (bool, string)"
	FunctionNameJiraBoardAccessHandler             = "func JiraBoardAccessHandler(requestPath string, jiraProjData jwtOperations.AtlassianJiraProject, uuid string, rcuid string) (bool, string) "
	FunctionNameInjectionBytes                     = "func InjectionBytes(policy *jwtOperations.RestrictionPolicy, flow *proxy.Flow, uuid string, rcuid string) []byte "
	FunctionNameRestriction                        = "func Restriction(ipAddress string) *LocationRestriction"
	FuntionNameEvaluateRestriction                 = "func EvaluateRestriction(ipAddress string, locations []string, accessControl bool, uuid string, rcuid string) (bool, string)"
	FunctionNameTimeBasedRestrictionHandler        = "func TimeBasedRestrictionHandler(startTime string, endTime string, timeZoneLocation string, accessControl string, uuid string, rcuid string) (bool, string)"
	FunctionNamePreventExportAndDownload           = "func PreventExportAndDownload(flow *proxy.Flow, networkCycle string, casbApp string, uuid string, rcuid string) bool"
	FunctionNameOnedriveFileCopyRestriction        = "func OnedriveFileCopyRestriction(flow *proxy.Flow) bool"
	FunctionNameOnedriveFileDeleteRestriction      = "func OnedriveFileDeleteRestriction(flow *proxy.Flow) bool"
	FunctionNameSharepointFileCopyRestriction      = "func SharepointFileCopyRestriction(flow *proxy.Flow) bool"
	FunctionNameSharepointFileDeleteRestriction    = "func SharepointFileDeleteRestriction(flow *proxy.Flow) bool"
	FunctionNameIpRestrictionHandler               = "func IpRestrictionHandler(ipList []string, restrictIP bool, ip string, uuid string, rcuid string) bool"
	FunctionNameDownloadFileTypeRestrictionHandler = "func DownloadFileTypeRestrictionHandler(fileType []string, accessControl string, contentDispositionHeader string, uuid string, rcuid string) (bool, string)"
)

type IpRestrictionInputCaseStructure struct {
	ipList     []string
	restrictIP bool
	ip         string
	uuid       string
	rcuid      string
}

type FileTypeInputCaseStructure struct {
	fileType                 []string
	accessControl            string
	contentDispositionHeader string
	uuid                     string
	rcuid                    string
}

type Office365CustomFeatureInputCaseStructure struct {
	flow *proxy.Flow
}

type OnedriveFileDeleteRestrictionInputCaseStructure struct{
	flow *proxy.Flow
}

type SharepointFileCopyRestrictionInputCaseStructure struct{
	flow *proxy.Flow
}

type PreventAccessFileInputCaseStructure struct{
	flow               *proxy.Flow
	networkCycle       string
	casbApp            string
}

type TimeBasedRestrictionInputCaseStructure struct{
	startTime         string
	endTime           string
	timeZoneLocation  string
	accessControl     string
	uuid              string
	rcuid             string
}
type EvaluateRestrictionInputCaseStructure struct{
	ipAddress        string
	locations        []string
	accessControl    bool
}
type InjectionBytesInputCaseStructure struct{
	policy             jwtOperations.RestrictionPolicy
	flow               proxy.Flow
	uuid, rcuid        string
}
type JiraBoardAccessHandlerInputCaseStructure struct{
	requestPath        string
	jiraProjData       AtlassianJiraProject
	uuid               string
	rcuid              string
}

type ConfluenceSpaceAccessHandlerInputCaseStructure struct{
	requestPath         string
	ConfluenceSpaceData AtlassianConfluenceSpace
	uuid                string
	rcuid               string
}

func init() {

	testResult := ConfluenceSpaceAccessHandlerTester()
	testResult = JiraBoardAccessHandlerTester()
	// testResult = InjectionBytesTester()
	testResult = CountryBasedRestrictionTester()
	testResult = TimeBasedRestrictionTester()
	testResult = PreventAccessFilesTester()
	testResult = Office365CustomFeatureTester()
	testResult = IpRestrictionTester()
	testResult = FileTypeBasedRestrictionTester()
	CasesPassed += testResult.PassedScore
	CasesFailed += testResult.FailedScore
}
