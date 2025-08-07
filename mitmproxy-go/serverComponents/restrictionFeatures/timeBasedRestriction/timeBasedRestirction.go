package timeBasedRestriction

import (
	"mitmproxy-go/loggerComponents/logger"
	"strings"
	"time"
)

func TimeBasedRestrictionHandler(startTime string, endTime string, timeZoneLocation string, accessControl string, uuid string, rcuid string) (bool, string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting time-based restriction handler")
	logger.Debug("Time restriction details - StartTime: %s, EndTime: %s, TimeZone: %s, AccessControl: %s",
		startTime, endTime, timeZoneLocation, accessControl)

	logger.Debug("Loading target timezone")
	targetTimeZone, err := time.LoadLocation(timeZoneLocation)
	if err != nil {
		logger.Error("Failed to load timezone location - TimeZone: %s, Error: %v", timeZoneLocation, err)
	}
	logger.Debug("Timezone loaded successfully - TimeZone: %s", targetTimeZone.String())

	logger.Debug("Getting current time in target timezone")
	currentTime := time.Now().In(targetTimeZone)
	today := TruncateToStartOfDay(currentTime)
	logger.Debug("Current time details - CurrentTime: %v, TodayStart: %v", currentTime, today)

	logger.Debug("Parsing start time boundary")
	lowerBound, err := time.Parse("15:04", startTime)
	if err != nil {
		logger.Error("Invalid start time format - StartTime: %s, Error: %v", startTime, err)
		return false, currentTime.Format("2006-01-02 15:04:05")
	}
	logger.Debug("Start time parsed successfully - LowerBound: %v", lowerBound)

	logger.Debug("Parsing end time boundary")
	upperBound, err := time.Parse("15:04", endTime)
	if err != nil {
		logger.Error("Invalid end time format - EndTime: %s, Error: %v", endTime, err)
		return false, currentTime.Format("2006-01-02 15:04:05")
	}
	logger.Debug("End time parsed successfully - UpperBound: %v", upperBound)

	// If upperbound lower bound than upper bound is of next day.
	logger.Debug("Checking if time bounds span across days")
	if upperBound.Equal(lowerBound) || upperBound.Before(lowerBound) {
		logger.Debug("Upper bound is before/equal to lower bound, adjusting to next day")
		upperBound = upperBound.Add(24 * time.Hour)
		logger.Debug("Upper bound adjusted - NewUpperBound: %v", upperBound)
	}

	logger.Debug("Converting bounds to absolute time for today")
	lowerBound = today.Add(toDuration(lowerBound))
	upperBound = today.Add(toDuration(upperBound))
	logger.Debug("Absolute time bounds - LowerBound: %v, UpperBound: %v", lowerBound, upperBound)

	withinLimits := (currentTime.Equal(lowerBound) || currentTime.After(lowerBound)) && (currentTime.Equal(upperBound) || currentTime.Before(upperBound))
	logger.Debug("Time boundary check - CurrentTime: %v, WithinLimits: %t", currentTime, withinLimits)

	logger.Debug("Processing access control setting")
	if strings.TrimSpace(accessControl) == "" {
		logger.Debug("Empty access control, defaulting to 'allow'")
		accessControl = "allow"
	}
	logger.Debug("Access control determined - AccessControl: %s", accessControl)

	logger.Debug("Evaluating time-based access decision")
	if accessControl == "allow" && withinLimits {
		logger.Info("Time-based restriction passed - access allowed within time window")
		logger.Debug("Access granted - AccessControl: allow, WithinLimits: true, CurrentTime: %v", currentTime)
		return true, currentTime.Format("2006-01-02 15:04:05")
	} else if accessControl == "deny" && !withinLimits {
		logger.Info("Time-based restriction passed - access allowed outside denied time window")
		logger.Debug("Access granted - AccessControl: deny, WithinLimits: false, CurrentTime: %v", currentTime)
		return true, currentTime.Format("2006-01-02 15:04:05")
	}

	logger.Info("Time-based restriction failed - access denied")
	logger.Debug("Access denied - AccessControl: %s, WithinLimits: %t, CurrentTime: %v", accessControl, withinLimits, currentTime)
	return false, currentTime.Format("2006-01-02 15:04:05")
}

func TruncateToStartOfDay(t time.Time) time.Time {
	logger.Debug("Truncating time to start of day - InputTime: %v", t)
	result := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location())
	logger.Debug("Truncation completed - StartOfDay: %v", result)
	return result
}

func toDuration(date time.Time) time.Duration {
	logger.Debug("Converting time to duration - InputTime: %v", date)
	duration := time.Hour*time.Duration(date.Hour()) +
		time.Minute*time.Duration(date.Minute()) +
		time.Second*time.Duration(date.Second())
	logger.Debug("Duration conversion completed - Duration: %v", duration)
	return duration
}
