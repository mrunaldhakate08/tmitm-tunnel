// Initializing the storage to set the Access token
var storage = chrome.storage.local;

// We are targeting the window onload page event to get the value of JWT
window.onload = (event) => {
  var url = new URL(window.location.href);
  let searchParams = new URLSearchParams(url.search);

  // Check if there are any query parameters
  if (Array.from(searchParams).length > 0) {
    // Hide the entire page
    document.body.style.display = 'none';

    // Retrieve the values of query parameters
    let accessToken = searchParams.get('jwt');
    let SAMLResponse = searchParams.get('SAMLResponse');
    let RelayState = searchParams.get('RelayState');
    SAMLResponse = SAMLResponse.replace(/ /g, "+");

    extensionConfig = {
      jwt: accessToken,
    };

    storage.set({ moExtensionConfig: extensionConfig }, () => {
      console.log('Configuration saved', extensionConfig);
    });

    localStorage.setItem('x-access', accessToken);
    chrome.runtime.sendMessage({key: accessToken});

    // Remove query parameters from the URL
    let postUrl = url.origin + url.pathname;

    // Inject script to make a form POST
    const form = document.createElement('form');
    form.method = 'post';
    form.action = postUrl; // URL without query parameters

    // Create hidden fields
    const createHiddenField = (name, value) => {
      const hiddenField = document.createElement('input');
      hiddenField.type = 'hidden';
      hiddenField.name = name;
      hiddenField.value = value;
      return hiddenField;
    };


    // Append hidden fields to the form
    form.appendChild(createHiddenField('SAMLResponse', SAMLResponse));
    form.appendChild(createHiddenField('RelayState', RelayState));

    document.body.appendChild(form);
    form.submit();
  }
};



