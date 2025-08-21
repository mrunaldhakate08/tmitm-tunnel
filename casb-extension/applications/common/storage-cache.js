// Single shared instance across all contexts
const globalStorage = {
  data: {},
  isInitialized: false,
  initPromise: null,

  // Load data from chrome.storage.local  
  init: function(callback) {
    // Return existing promise if already initialized
    if (this.initPromise) {
      if (callback) {
        this.initPromise.then(callback);
      }
      return this.initPromise;
    }

    // Create new initialization promise
    this.initPromise = new Promise((resolve, reject) => {
      try {
        chrome.storage.local.get(null, (items) => {
          if (chrome.runtime.lastError) {
            console.error('Error loading storage data:', chrome.runtime.lastError);
            this.data = {};
            reject(chrome.runtime.lastError);
          } else {
            this.data = items || {};
            this.isInitialized = true;
            console.log('globalStorage initialized successfully');
            resolve();
          }
        });
      } catch (error) {
        console.error('Error initializing storage cache:', error);
        this.data = {};
        reject(error);
      }
    });

    // Set up change listener
    if (!this.changeListenerSet) {
      this.listenForChanges();
      this.changeListenerSet = true;
    }

    if (callback) {
      this.initPromise.then(callback).catch(callback);
    }

    return this.initPromise;
  },

  get: function(keys, callback) {
    const keyArray = Array.isArray(keys) ? keys : [keys];
    
    try {
      if (!this.isInitialized) {
        this._getFromChromeStorage(keyArray, callback);
        return;
      }

      const result = {};
      let allKeysFound = true;
      
      keyArray.forEach(key => {
        result[key] = this.data[key];
        if (result[key] === undefined) {
          allKeysFound = false;
        }
      });

      if (allKeysFound) {
        if (typeof callback === 'function') {
          callback(result);
        }
        return;
      }

      // If any key missing, fallback to direct chrome.storage.local access
      this._getFromChromeStorage(keyArray, callback);
    } catch (error) {
      console.error('Error getting data from storage cache:', error);
      this._getFromChromeStorage(keyArray, callback);
    }
  },

  _getFromChromeStorage: function(keyArray, callback) {
      chrome.storage.local.get(keyArray, (result) => {
        if (chrome.runtime.lastError) {
          console.error('Error getting data from chrome.storage.local:', chrome.runtime.lastError);
          const fallbackResult = {};
          keyArray.forEach(k => fallbackResult[k] = undefined);
          callback(fallbackResult);
        } else {
          callback(result);
        }
      });
  },

  // Set data in cache and chrome.storage.local
  set: function(key, value, callback) {
    try {
      this.data[key] = value;
      chrome.storage.local.set({ [key]: value }, () => {
        if (chrome.runtime.lastError) {
          console.error('Error setting storage data:', chrome.runtime.lastError);
        }
        if (callback) callback();
      });
    } catch (error) {
      console.error('Error setting data in storage cache:', error);
      if (callback) callback();
    }
  },

  // Remove data from cache and chrome.storage.local
  remove: function(key, callback) {
    try {
      delete this.data[key];
      chrome.storage.local.remove(key, () => {
        if (chrome.runtime.lastError) {
          console.error('Error removing storage data:', chrome.runtime.lastError);
        }
        if (callback) callback();
      });
    } catch (error) {
      console.error('Error removing data from storage cache:', error);
      if (callback) callback();
    }
  },

  // Listen for changes in chrome.storage.local
  listenForChanges: function() {
    if (this.changeListenerSet) return;
    try {
      chrome.storage.onChanged.addListener((changes, area) => {
        if (area === 'local') {
          for (let [key, { newValue }] of Object.entries(changes)) {
            this.data[key] = newValue;
          }
        }
      });
      this.changeListenerSet = true;
    } catch (error) {
      console.error('Error setting up storage change listener:', error);
    }
  },

  isReady: function() {
    return this.isInitialized;
  },

  reset: function() {
    this.data = {};
    this.isInitialized = false;
    this.initPromise = null;
    this.changeListenerSet = false;
  }
};

// Make it work in both service worker and browser environments
if (typeof module !== 'undefined' && module.exports) {
  module.exports = globalStorage;
} else if (typeof window !== 'undefined') {
  // In browser context (popup, options page), make it globally available
  window.globalStorage = globalStorage;
} else {
  // In service worker context, make it globally available
  self.globalStorage = globalStorage;
}