// when this js is called hide the existing request body and instead show a loader

(function() {
  'use strict';
  
  // Function to hide existing content and show loader
  function showLoader() {
    // Hide the main content/body
    const body = document.body;
    if (body) {
      // Store original content for later restoration if needed
      if (!body.hasAttribute('data-original-content')) {
        body.setAttribute('data-original-content', body.innerHTML);
      }
      
      // Create and show loader
      const loaderHTML = `
        <div id="casb-loader" style="
          position: fixed;
          top: 0;
          left: 0;
          width: 100%;
          height: 100%;
          background: rgba(255, 255, 255, 0.95);
          display: flex;
          flex-direction: column;
          justify-content: center;
          align-items: center;
          z-index: 9999;
          font-family: Arial, sans-serif;
        ">
          <div style="
            width: 50px;
            height: 50px;
            border: 5px solid #f3f3f3;
            border-top: 5px solid #3498db;
            border-radius: 50%;
            animation: spin 1s linear infinite;
            margin-bottom: 20px;
          "></div>
          <div style="
            color: #333;
            font-size: 18px;
            font-weight: bold;
          ">Clearing session...</div>
          <div style="
            color: #666;
            font-size: 14px;
            margin-top: 10px;
          ">Please wait while we secure your session</div>
        </div>
        <style>
          @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
          }
        </style>
      `;
      
      body.innerHTML = loaderHTML;
    }
  }
  
  // Function to hide loader and restore content (if needed)
  function hideLoader() {
    const loader = document.getElementById('casb-loader');
    if (loader) {
      loader.remove();
    }


    // Optionally restore original content
    const body = document.body;
    if (body && body.hasAttribute('data-original-content')) {
      body.innerHTML = body.getAttribute('data-original-content');
      body.removeAttribute('data-original-content');
    }
  }
  
  // Show loader immediately when script loads
  showLoader();
  
  // Listen for messages from background script (if needed)
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.action === 'hideLoader') {
      hideLoader();
    } else if (message.action === 'showLoader') {
      showLoader();
    }
    sendResponse({ success: true });
  });
  

  //redirect to the postLogoutRedirectURL after 2 seconds
  setTimeout(() => {
    const url = new URL(window.location.href);
    const urlParams = url.searchParams;
    const postLogoutRedirectUrl = urlParams.get('postLogoutRedirectURL');
    window.location.href = postLogoutRedirectUrl;
  }, 2000);


  // Auto-hide loader after a delay (fallback)
  // setTimeout(() => {
  //   hideLoader();
  // }, 5000); // 5 seconds timeout
  
})();