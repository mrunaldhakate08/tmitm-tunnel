let storage = chrome.storage.sync;

window.onload = async(event) => {
chrome.storage.sync.get('formPostData', async function (data) {
    if (chrome.runtime.lastError) {
        console.error("Error retrieving formPostData:", chrome.runtime.lastError);
        return;
    }
    
    if (data.formPostData) {
        console.log("Form Post Data:", data.formPostData);
    } else {
        console.log("No form post data found.");
    }
    
        console.log("data.formPostData.SAMLResponse: ",data.formPostData.SAMLResponse)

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
        form.submit();
    });
}