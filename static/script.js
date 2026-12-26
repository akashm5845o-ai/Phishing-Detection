const scanForm = document.getElementById("scanForm");
const scanButton = document.getElementById("scanButton");
const loadingMessage = document.getElementById("loadingMessage");
const urlInput = document.getElementById("urlInput");

if (scanForm) {

    scanForm.addEventListener("submit", function(event) {

        if (!urlInput.value.trim()) {
            event.preventDefault();
            alert("Please enter a website URL.");
            return;
        }

        scanButton.disabled = true;
        scanButton.textContent = "SCANNING...";

        loadingMessage.style.display = "block";
    });

}
