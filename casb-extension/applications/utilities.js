function saveFormPostData(samlResponse, relayState, actionUrl) {
    let dataToSave = {
        formPostData: {
            SAMLResponse: samlResponse,
            RelayState: relayState,
            actionUrl: actionUrl
        }
    };

    chrome.storage.local.set(dataToSave, function() {
        console.log("Form post data saved successfully.");
    });
}


function deleteFormPostData() {
    chrome.storage.local.remove('formPostData', function() {
        console.log("Form post data deleted successfully.");
    });
}

function checkWindow(){
    return new Promise((resolve) => {
        chrome.windows.getCurrent({ populate: true }, function (currentWindow) {
            resolve(currentWindow.incognito)
        });
    });
}

function generateRandomString(length){
    const characters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()abcdefghijklmnopqrstuvwxyz';
    let randomString = '';
    for (let i = 0; i < length; i++) {
      const randomIndex = Math.floor(Math.random() * characters.length);
      randomString += characters.charAt(randomIndex);
    }
    return randomString;
  
}

function isAppEnabled(config) {
    const stack = [config];
    while (stack.length > 0) {
      const current = stack.pop();
  
      if (typeof current === 'object' && current !== null) {
        if ('enable' in current) {
          if (current.enable === true) {
            return true;
          }
        }
        for (let key in current) {
          stack.push(current[key]);
        }
      }
    }
  
    return false;
  }
