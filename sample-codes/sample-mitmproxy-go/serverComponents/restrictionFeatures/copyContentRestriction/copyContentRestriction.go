package copyContentRestriction

/*

Un-Obfuscated version of script for restricting Copy from page:

		document.addEventListener('contextmenu', function(event) {
		    event.preventDefault();
		});
		document.addEventListener('dragstart', function(event) {
		    e.preventDefault();
		});
		document.addEventListener('keydown', function(event) {
		    if ((event.ctrlKey && event.shiftKey && (event.key === 'I' || event.key === 'J' || event.key === 'C')) ||
		        (event.metaKey && event.shiftKey && (event.key === 'I' || event.key === 'J' || event.key === 'C'))) {
		        event.preventDefault();
		    }
		    if (event.ctrlKey && event.key === 'c') {
		        event.preventDefault();
		    }
		    if (event.ctrlKey && event.key === 'u') {
		        event.preventDefault();
		    }
		});

*/

func InjectionBytes() []byte {
	return []byte(`</html><script type="text/javascript">
        document.addEventListener("contextmenu", function(event) {
		    event.preventDefault();
		});
		document.addEventListener('dragstart', function(event) {
		    e.preventDefault();
		});
		document.addEventListener('keydown', function(event) {

		    if ((event.ctrlKey && event.shiftKey && (event.key === 'I' || event.key === 'J' || event.key === 'C')) ||
		        (event.metaKey && event.shiftKey && (event.key === 'I' || event.key === 'J' || event.key === 'C'))) {
		        event.preventDefault();
		    }
		    if (event.ctrlKey && event.key === 'c') {
		        event.preventDefault();
		    }
		    if (event.ctrlKey && event.key === 'u') {
		        event.preventDefault();
		    }
			
		});

		document.addEventListener("cut", (event) => {
			window.alert("Cut event disabled")
			event.preventDefault();
		  });

		document.addEventListener("copy", (event) => {
			window.alert("Copy event disabled")
			event.preventDefault();
		});

		document.addEventListener("paste", (event) => {
			event.preventDefault();
		});

        </script>`)
}
