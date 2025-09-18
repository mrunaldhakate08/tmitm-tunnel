  const url = new URL(window.location.href);
  var hostname = url.hostname;
  var configEndpoint;
  switch (hostname) {
    case "vgapval.valgenesis.net":
        configEndpoint = "https://vgapval.valgenesis.net/PANACEA-VAL-PLUGINS/TestFunction/config.json";
        break;
    case "vgapprd.valgenesis.net":
        configEndpoint = "https://vgapprd.valgenesis.net/PANACEA-PRD-PLUGINS/TestFunction/config.json";
        break;
    case "vgapdev.valgenesis.net":
        configEndpoint = "https://vgapdev.valgenesis.net/PANACEA-DEV-PLUGINS/TestFunction/config.json";
        break;
    default:
        break;
  }

  if (configEndpoint) {
    console.log("Config Endpoint is populated");
    fetch(configEndpoint)
      .then(response => response.json())
      .then(data => {
        console.log("Config fetched successfully");
      })
      .catch(error => {
        console.error("Error fetching config:", error);
      });
  }