package services

import (
	"sync"
	"time"
)

type UserSessionData struct {
	Gat          string                `json:"gat"`
	IsSession    bool                  `json:"session"`
	FetchDetails *TokenRetrievalObject `json:"fetchDetails,omitempty"`
}

// Session stores session-related information
type Session struct {
	LastAccessed time.Time
	Data         UserSessionData
}

// SessionStore is a thread-safe map to store sessions
var (
	sessionStore = make(map[string]*Session)
	sessionMutex sync.RWMutex
)

// InitSessionManager starts the session cleanup and update routine
func InitSessionManager() {
	ticker := time.NewTicker(15 * time.Second)
	go func() {
		for range ticker.C {
			updateSessions()
		}
	}()
}

// updateSessions updates session data and removes expired sessions
func updateSessions() {
	// First collect the sessions to process outside the lock
	var sessionsToUpdate []struct {
		key     string
		details *TokenRetrievalObject
	}
	var keysToDelete []string

	// Critical section - only for collecting data, minimize lock time
	sessionMutex.RLock()
	currentTime := time.Now()
	for key, session := range sessionStore {
		if currentTime.Sub(session.LastAccessed) > time.Hour {
			keysToDelete = append(keysToDelete, key)
		} else if session.Data.FetchDetails != nil {
			sessionsToUpdate = append(sessionsToUpdate, struct {
				key     string
				details *TokenRetrievalObject
			}{key, session.Data.FetchDetails})
		} else {
			keysToDelete = append(keysToDelete, key)
		}
	}
	sessionMutex.RUnlock()

	// Process updates outside lock
	updatedSessions := make(map[string]UserSessionData)
	for _, item := range sessionsToUpdate {
		data := RetriveGatTokenFromCentralizedStore(item.details)
		if data != nil {
			updatedSessions[item.key] = UserSessionData{
				Gat:       data.Gat,
				IsSession: data.Status,
			}
		} else {
			keysToDelete = append(keysToDelete, item.key)
		}
	}

	// Apply updates with lock
	if len(updatedSessions) > 0 || len(keysToDelete) > 0 {
		sessionMutex.Lock()
		// Apply updates
		for key, data := range updatedSessions {
			if _, exists := sessionStore[key]; exists {
				sessionStore[key].Data = data
				sessionStore[key].LastAccessed = time.Now()
			}
		}
		// Apply deletions
		for _, key := range keysToDelete {
			delete(sessionStore, key)
		}
		sessionMutex.Unlock()
	}
}

// GetSession retrieves a session by ID
func GetSession(id string) *Session {
	// First try with read lock
	sessionMutex.RLock()
	session, exists := sessionStore[id]
	sessionMutex.RUnlock()

	if !exists {
		return nil
	}

	// Session exists, update access time with write lock
	sessionMutex.Lock()
	defer sessionMutex.Unlock()

	// Check again after acquiring write lock (may have been deleted)
	if session, exists = sessionStore[id]; exists {
		session.LastAccessed = time.Now()
		return session
	}
	return nil
}

// SetSession stores a new session with id and data
func SetSession(id string, data UserSessionData) {
	sessionMutex.Lock()
	defer sessionMutex.Unlock()

	sessionStore[id] = &Session{
		LastAccessed: time.Now(),
		Data:         data,
	}
}
