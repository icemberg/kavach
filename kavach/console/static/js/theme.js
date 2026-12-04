// Runs before the page paints: apply the saved theme (or the system one) so there is no flash.
(function () {
  var saved = null;
  try { saved = localStorage.getItem("kavach-theme"); } catch (e) { /* storage blocked */ }
  var dark = saved ? saved === "dark" : window.matchMedia("(prefers-color-scheme: dark)").matches;
  document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
})();
