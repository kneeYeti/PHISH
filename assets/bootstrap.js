// Catch any module load failure, including the UI controller itself.
(() => {
  const form = document.getElementById("assessment-form");
  const feedback = document.getElementById("feedback");
  form.addEventListener("submit", event => event.preventDefault());
  feedback.textContent = "Loading the local assessment engine…";
  const markUnavailable = () => {
    document.getElementById("engine").textContent = "Unavailable";
    document.getElementById("psl").textContent = "Unavailable";
    document.getElementById("domain-recognition").textContent = "Unavailable";
    feedback.textContent = "The local assessment engine or its reference data could not load. Reload this page and try again.";
  };
  import("./assessment-local.js").then(module => module.startAssessment()).catch(markUnavailable);
})();
