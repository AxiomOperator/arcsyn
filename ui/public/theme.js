// Applies the stored theme before first paint, so a light-theme user sees no dark flash.
// A file rather than an inline script: the CSP allows only same-origin scripts.
// Keep the key and the dark default in step with src/components/theme-provider.tsx.
(function () {
  var theme = "dark";
  try {
    theme = localStorage.getItem("arcsyn-ui-theme") || "dark";
  } catch (e) {}
  if (theme === "system")
    theme = matchMedia("(prefers-color-scheme: dark)").matches
      ? "dark"
      : "light";
  if (theme !== "light") theme = "dark";
  // index.html starts dark so the page is dark without scripts; swap it if needed.
  document.documentElement.classList.remove("light", "dark");
  document.documentElement.classList.add(theme);
})();
