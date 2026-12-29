// A static mirror may have no coordinator. Only offer the link on an origin
// with a live, anonymous board, without sending credentials or any user data.
(() => {
  const link = document.getElementById("work-board");
  if (!link || !/^https?:$/.test(location.protocol)) return;
  fetch("/work/api/board", { credentials: "omit", cache: "no-store", redirect: "error" })
    .then(response => response.ok ? response.json() : null)
    .then(value => {
      if (value?.me === null && Number.isSafeInteger(value?.counts?.total)) link.hidden = false;
    })
    .catch(() => {});
})();
