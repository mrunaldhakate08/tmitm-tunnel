function saveFormPostData(samlResponse, relayState, actionUrl) {
    let dataToSave = {
        formPostData: {
            SAMLResponse: samlResponse,
            RelayState: relayState,
            actionUrl: actionUrl
        }
    };

    chrome.storage.sync.set(dataToSave, function() {
        console.log("Form post data saved successfully.");
    });
}


function deleteFormPostData() {
    chrome.storage.sync.remove('formPostData', function() {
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
