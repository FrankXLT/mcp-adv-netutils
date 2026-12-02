/* Pre-paint theme & density restore (CSP-safe synchronous script) */
(function () {
  var root = document.documentElement;
  var ok = { white: 1, paper: 1, "dark-paper": 1, dark: 1 };
  var theme = "", density = "";
  try {
    var q = new URLSearchParams(window.location.search || "").get("theme");
    if (q && ok[q] === 1) {
      theme = q;
    } else {
      var st = window.localStorage;
      var k1 = st.getItem("oaw_theme_v99");
      var k2 = st.getItem("quiet-ui-site-theme");
      var k3 = st.getItem("netutils_theme");
      theme = ok[k1] === 1 ? k1 : (ok[k2] === 1 ? k2 : (ok[k3] === 1 ? k3 : ""));
    }
    density = window.localStorage.getItem("netutils_density") || "";
  } catch (_err) {}
  if (ok[theme] !== 1) theme = "white";
  root.dataset.theme = theme;
  if (density === "d2" || density === "d3") root.dataset.density = density;
  var meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) meta.setAttribute("content", theme === "dark" || theme === "dark-paper" ? "dark" : "light");
})();
