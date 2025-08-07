package countryBasedRestriction

import (
	"encoding/json"
	"fmt"
	"io/ioutil"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"net/http"
	"strings"
)

type LocationRestriction struct {
	HostName  string
	APIKey    string
	QueryKey  string
	IPAddress string
}

type LocationData struct {
	City       string `json:"city"`
	Continent  string `json:"continent"`
	Country    string `json:"country"`
	IsProxy    bool   `json:"proxy"`
	Query      string `json:"query"`
	RegionName string `json:"regionName"`
	Status     string `json:"status"`
}

func Restriction(ipAddress string) *LocationRestriction {
	return &LocationRestriction{
		HostName:  "pro.ip-api.com",
		APIKey:    envConfig.RetrieveAuthConfig().IpProApiKey,
		QueryKey:  envConfig.RetrieveAuthConfig().IpProApiQueryKey,
		IPAddress: ipAddress,
	}
}

var LocationListSession = make(map[string]string)

func (locationRestrictionConfig *LocationRestriction) GetLocation() ([]byte, error) {
	logger.Info("Starting geolocation API request")
	logger.Debug("Geolocation request details - HostName: %s, IPAddress: %s", locationRestrictionConfig.HostName, locationRestrictionConfig.IPAddress)

	url := fmt.Sprintf("http://%s/json/%s?key=%s&fields=%s", locationRestrictionConfig.HostName, locationRestrictionConfig.IPAddress, locationRestrictionConfig.APIKey, locationRestrictionConfig.QueryKey)

	logger.Debug("Geolocation API URL constructed - URL: %s", url)

	response, err := http.Get(url)
	if err != nil {
		logger.Error("Failed to send HTTP request to geolocation API - URL: %s, Error: %v", url, err)
		return nil, err
	}
	defer response.Body.Close()
	logger.Debug("HTTP response received - StatusCode: %d", response.StatusCode)

	logger.Debug("Reading response body from geolocation API")
	body, err := ioutil.ReadAll(response.Body)
	if err != nil {
		logger.Error("Failed to read response body from geolocation API - ResponseBody: %s, Error: %v", response.Body, err)
		return nil, err
	}
	logger.Debug("Response body read successfully - Body: %s", string(body))

	logger.Info("Geolocation API request completed successfully")
	return body, nil
}

func EvaluateRestriction(ipAddress string, locations []string, accessControl bool, uuid string, rcuid string) (bool, string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting country-based restriction evaluation")
	logger.Debug("Country restriction details - IPAddress: %s, AllowedLocations: %v, AccessControl: %t",
		ipAddress, locations, accessControl)

	var userLocation string
	remoteAddr := strings.Split(ipAddress, ":")[0]
	logger.Debug("Extracted IP address from remote address - RemoteAddr: %s, ExtractedIP: %s", ipAddress, remoteAddr)

	logger.Debug("Checking location cache for existing entry")
	if value, exists := LocationListSession[remoteAddr]; exists {
		userLocation = value
		logger.Debug("Location found in cache - CachedLocation: %s", userLocation)
	} else {
		logger.Debug("Location not in cache, performing API lookup")
		locationRestriction := Restriction(remoteAddr)

		logger.Debug("Calling geolocation API")
		locationData, err := locationRestriction.GetLocation()
		if err != nil {
			logger.Error("Error retrieving location from API - IPAddress: %s, Error: %v", remoteAddr, err)
			return false, "ERROR_IN_LOCATION_RETRIEVAL"
		}
		logger.Debug("Geolocation API response received - Response: %s", string(locationData))

		logger.Debug("Parsing JSON response from geolocation API")
		var locationDataJson LocationData
		err = json.Unmarshal(locationData, &locationDataJson)
		if err != nil {
			logger.Error("Error decoding location JSON response - Response: %s, Error: %v", string(locationData), err)
			return false, "ERROR_IN_LOCATION_RETRIEVAL"
		}
		logger.Debug("Location data parsed successfully - LocationData: %+v", locationDataJson)

		userLocation = locationDataJson.Country
		LocationListSession[remoteAddr] = userLocation
		logger.Debug("Location cached for future requests - IPAddress: %s, Country: %s", remoteAddr, userLocation)
	}

	logger.Debug("Starting location matching against allowed list")
	logger.Debug("Location comparison - UserLocation: %s, AllowedLocations: %v", userLocation, locations)

	for i := 0; i < len(locations); i++ {
		logger.Debug("Checking location match - UserLocation: %s, AllowedLocation: %s", userLocation, locations[i])
		if locations[i] == userLocation {
			logger.Info("Country-based restriction evaluation completed - location matched")
			logger.Debug("Location matched - UserLocation: %s, MatchedLocation: %s, AccessControl: %t",
				userLocation, locations[i], accessControl)
			return accessControl, userLocation
		}
	}

	logger.Info("Country-based restriction evaluation completed - location not matched")
	logger.Debug("No location match found - UserLocation: %s, AllowedLocations: %v, ReversedAccessControl: %t",
		userLocation, locations, !accessControl)
	return !accessControl, userLocation
}
