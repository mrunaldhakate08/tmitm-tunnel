let storage = chrome.storage.local;

window.onload = async(event) => {
    chrome.storage.local.get('formPostData', async function (data) {
        chrome.runtime.sendMessage({action: "enableProxy"}, function() {});
    if (chrome.runtime.lastError) {
        console.error("Error retrieving formPostData:", chrome.runtime.lastError);
        return;
    }
    
        // Inject script to make a form POST
        const form = document.createElement('form');
        form.method = 'post';
        form.action = data.formPostData.actionUrl; // URL without query parameters
        // Create hidden fields
        const createHiddenField = (name, value) => {
            const hiddenField = document.createElement('input');
            hiddenField.type = 'hidden';
            hiddenField.name = name;
            hiddenField.value = value;
            return hiddenField;
        };
        // Append hidden fields to the form
        form.appendChild(createHiddenField('SAMLResponse', data.formPostData.SAMLResponse));
        form.appendChild(createHiddenField('RelayState', data.formPostData.RelayState));
        document.body.appendChild(form);
        chrome.runtime.sendMessage({action: "deleteFormPostData"}, function() {});
        form.submit();
    });
}