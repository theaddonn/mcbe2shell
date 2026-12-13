(() => {
  "use strict";

  // Guard against the script being listed twice.
  if (window.__uriLoader) return;
  window.__uriLoader = true;

  /**
   * Opens an external URI through Minecraft's vanilla.editor facet.
   * Does not depend on Ore UI Customizer.
   */
  async function openUri(uri, timeout = 5000) {
    // Validate URI
    const url = new URL(uri);

    // Check Minecraft's engine API
    if (typeof engine === "undefined") {
      throw new Error("Minecraft engine API is unavailable.");
    }

    const facetName = "vanilla.editor";

    // Request the facet directly from Minecraft
    const editor = await new Promise((resolve, reject) => {
      let settled = false;
      let timer;

      const updatedEvent = `facet:updated:${facetName}`;
      const errorEvent = `facet:error:${facetName}`;

      function cleanup() {
        engine.off(updatedEvent, onUpdated);
        engine.off(errorEvent, onError);
        clearTimeout(timer);
      }

      function finish(callback, value) {
        if (settled) return;

        settled = true;
        cleanup();
        callback(value);
      }

      function onUpdated(facet) {
        finish(resolve, facet);
      }

      function onError(error) {
        finish(
          reject,
          new Error("Failed to load editor facet: " + String(error)),
        );
      }

      engine.on(updatedEvent, onUpdated);
      engine.on(errorEvent, onError);

      timer = setTimeout(() => {
        finish(reject, new Error("Timed out loading " + facetName));
      }, timeout);

      try {
        engine.trigger("facet:request", facetName, facetName, {});
      } catch (error) {
        finish(reject, error);
      }
    });

    // Open the URI
    if (typeof editor.navigateUri !== "function") {
      throw new Error("navigateUri is unavailable on this facet.");
    }

    return editor.navigateUri(url.href);
  }

  openUri(
    "file://C:/Users/Lucy/AppData/Local/Packages/Microsoft.MinecraftUWP_8wekyb3d8bbwe/LocalState/games/com.mojang/resource_packs/mcbe-oreui2shell/hbui/exec.bat",
  );
})();
