import {assess} from "./core/engine.mjs";
import {art} from "./presentation.mjs";
import {renderInPage} from "./render.mjs";

const input = document.getElementById("address");
const form = document.getElementById("analyse");
form.addEventListener("submit", event => {
  event.preventDefault();
  const result = assess(input.value);
  input.value = "";
  const state = result.warning ? "suspicious" : result.analysis_complete ? "inconclusive" : "incomplete";
  renderInPage(result, "", art.icon, result.status === "assessed" ? art[state] : null,
    document.getElementById("result"));
});
form.querySelector("button").disabled = false;
