/* Verity showcase site — Arena "Service check" demo.
   The game is client-side only: no network requests, no storage, no real
   verification. The optional live stats panel below fetches coarse public
   counters when an endpoint is configured, and otherwise stays on sample data. */
(function () {
  "use strict";

  var board = document.getElementById("arena-board");
  var startBtn = document.getElementById("arena-start");
  var resetBtn = document.getElementById("arena-reset");
  var statusEl = document.getElementById("arena-status");
  var resultEl = document.getElementById("arena-result");
  var resultKey = document.getElementById("arena-result-key");
  var helpEl = document.getElementById("arena-game-help");
  if (!board || !startBtn || !resetBtn || !statusEl || !resultEl || !resultKey || !helpEl) return;

  var SIZE = 9;
  var SEQUENCE_LENGTH = 3;
  var DEFAULT_HELP = helpEl.textContent;
  var REDUCED = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;

  var tiles = [];
  var timers = [];
  var state = "idle"; // idle | showing | input | failed | tripped
  var sequence = [];
  var step = 0;

  function prefersReduced() {
    return Boolean(REDUCED && REDUCED.matches);
  }

  function pad2(n) {
    return n < 10 ? "0" + n : String(n);
  }

  function clearTimers() {
    timers.forEach(function (id) { clearTimeout(id); });
    timers = [];
  }

  function later(fn, ms) {
    timers.push(setTimeout(fn, ms));
  }

  function setStatus(text) {
    statusEl.textContent = text;
  }

  function randomHex(bytes) {
    var out = "";
    var i;
    if (window.crypto && window.crypto.getRandomValues) {
      var arr = new Uint8Array(bytes);
      window.crypto.getRandomValues(arr);
      for (i = 0; i < arr.length; i++) out += (arr[i] + 0x100).toString(16).slice(1);
      return out;
    }
    for (i = 0; i < bytes * 2; i++) out += Math.floor(Math.random() * 16).toString(16);
    return out;
  }

  function pickSequence() {
    var pool = [];
    var i;
    for (i = 0; i < SIZE; i++) pool.push(i);
    for (i = pool.length - 1; i > 0; i--) {
      var k = Math.floor(Math.random() * (i + 1));
      var tmp = pool[i];
      pool[i] = pool[k];
      pool[k] = tmp;
    }
    return pool.slice(0, SEQUENCE_LENGTH);
  }

  function describeSequence() {
    return sequence.map(function (n) { return n + 1; }).join(", then ");
  }

  function reset(message) {
    clearTimers();
    state = "idle";
    sequence = [];
    step = 0;
    tiles.forEach(function (tile) {
      tile.disabled = true;
      tile.classList.remove("is-lit", "is-ok", "is-miss");
    });
    board.classList.remove("is-input");
    helpEl.textContent = DEFAULT_HELP;
    resultEl.hidden = true;
    resultEl.classList.remove("is-fresh");
    resultKey.textContent = "";
    resetBtn.hidden = true;
    startBtn.disabled = false;
    startBtn.textContent = "Start service check";
    setStatus(message || "Ready when you are. Start the check to begin.");
  }

  function flash(tileIndex, order) {
    var tile = tiles[tileIndex];
    if (!tile) return;
    tile.classList.add("is-lit");
    setStatus("Marker " + (order + 1) + " of " + sequence.length + ": tile " + (tileIndex + 1) + ".");
    later(function () {
      tile.classList.remove("is-lit");
    }, 520);
  }

  function beginInput() {
    if (state !== "showing") return;
    state = "input";
    step = 0;
    tiles.forEach(function (tile) {
      tile.classList.remove("is-lit");
      tile.disabled = false;
    });
    board.classList.add("is-input");
    if (prefersReduced()) {
      setStatus("Your turn. Select the tiles in this order: " + describeSequence() + ".");
    } else {
      setStatus("Your turn. Select the " + sequence.length + " tiles in the order they lit up.");
    }
    if (typeof board.focus === "function") board.focus({ preventScroll: true });
  }

  function trip() {
    clearTimers();
    state = "tripped";
    tiles.forEach(function (tile) {
      tile.disabled = true;
      tile.classList.remove("is-lit", "is-ok");
    });
    resultKey.textContent = "vfy_canary_demo_" + randomHex(8);
    resultEl.hidden = false;
    resultEl.classList.remove("is-fresh");
    void resultEl.offsetWidth;
    resultEl.classList.add("is-fresh");
    resetBtn.hidden = true;
    startBtn.disabled = false;
    startBtn.textContent = "Run it again";
    helpEl.textContent = DEFAULT_HELP;
    setStatus("Canary tripped: this would block the session. Simulated only; nothing left your browser.");
  }

  function start() {
    clearTimers();
    state = "showing";
    step = 0;
    sequence = pickSequence();
    resultEl.hidden = true;
    resultEl.classList.remove("is-fresh");
    resultKey.textContent = "";
    startBtn.disabled = true;
    startBtn.textContent = "In progress…";
    resetBtn.hidden = false;
    tiles.forEach(function (tile) {
      tile.disabled = true;
      tile.classList.remove("is-lit", "is-ok", "is-miss");
    });
    board.classList.remove("is-input");

    var spoken = describeSequence();
    if (prefersReduced()) {
      // Reduced motion: show the order as text instead of flashing tiles.
      helpEl.textContent = "Sequence: " + sequence.map(function (n) { return n + 1; }).join(" → ") + ". Select these tiles in this order.";
      setStatus("Sequence shown. Select the " + sequence.length + " tiles in order: " + spoken + ".");
      later(beginInput, 1200);
      return;
    }
    helpEl.textContent = "Watch the markers light up, then repeat the order.";
    setStatus("Watch the service markers.");
    sequence.forEach(function (tileIndex, i) {
      later(function () { flash(tileIndex, i); }, 650 + i * 900);
    });
    later(beginInput, 650 + sequence.length * 900 + 250);
  }

  function onTileClick(event) {
    if (state !== "input") return;
    var tile = event.currentTarget;
    var index = Number(tile.dataset.index);
    if (index === sequence[step]) {
      step += 1;
      tile.classList.add("is-ok");
      later(function () { tile.classList.remove("is-ok"); }, 320);
      if (step === sequence.length) {
        trip();
      } else {
        setStatus("Marker " + step + " of " + sequence.length + " matched. Select the next tile.");
      }
      return;
    }
    tile.classList.add("is-miss");
    state = "failed";
    tiles.forEach(function (t) { t.disabled = true; });
    setStatus("Wrong tile. Automated guesses miss like this too.");
    later(function () {
      reset("Wrong tile at step " + (step + 1) + ". Select Start service check to try a fresh sequence.");
    }, 500);
  }

  function buildBoard() {
    for (var i = 0; i < SIZE; i++) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "arena-tile";
      btn.dataset.index = String(i);
      btn.setAttribute("aria-label", "Tile " + pad2(i + 1));

      var num = document.createElement("span");
      num.className = "arena-tile-num mono";
      num.setAttribute("aria-hidden", "true");
      num.textContent = pad2(i + 1);
      btn.appendChild(num);

      btn.disabled = true;
      btn.addEventListener("click", onTileClick);
      board.appendChild(btn);
      tiles.push(btn);
    }
  }

  startBtn.addEventListener("click", start);
  resetBtn.addEventListener("click", function () { reset(); });
  buildBoard();
  reset();
})();

/* Public Arena stats: optional live fetch with silent sample fallback.
   Endpoint comes from <meta name="verity-arena-endpoint"> or data-endpoint on
   #arena-live. No endpoint means the panel stays hidden and the page keeps the
   sample table only. No data is stored. */
(function () {
  "use strict";

  var panel = document.getElementById("arena-live");
  if (!panel) return;
  var badge = document.getElementById("arena-live-badge");
  var tiles = document.getElementById("arena-live-tiles");
  var note = document.getElementById("arena-live-note");
  var refresh = document.getElementById("arena-live-refresh");
  if (!badge || !tiles || !note || !refresh) return;

  var meta = document.querySelector('meta[name="verity-arena-endpoint"]');
  var endpoint = ((meta && meta.getAttribute("content")) || (panel.dataset && panel.dataset.endpoint) || "").trim();
  if (!endpoint) return;

  var FIELDS = ["challenges_verified", "tokens_verified", "blocked", "agent_blocked", "agent_limited", "integrity_hits"];
  var TIMEOUT_MS = 5000;
  var requestSeq = 0;
  var controller = null;
  var timer = null;

  function readNumber(data, key) {
    var v = data && data[key];
    return typeof v === "number" && isFinite(v) && v >= 0 ? v : null;
  }

  function formatGenerated(value) {
    if (typeof value !== "string") return "";
    var d = new Date(value);
    if (isNaN(d.getTime())) return "";
    return d.toISOString().slice(0, 16).replace("T", " ") + " UTC";
  }

  function finish() {
    if (timer) { clearTimeout(timer); timer = null; }
    panel.removeAttribute("aria-busy");
    refresh.disabled = false;
  }

  function showLive(values, generatedAt) {
    finish();
    FIELDS.forEach(function (key) {
      var el = panel.querySelector('[data-arena-field="' + key + '"]');
      if (el) el.textContent = values[key].toLocaleString("en-US");
    });
    badge.textContent = "Live (24h)";
    tiles.hidden = false;
    var gen = formatGenerated(generatedAt);
    note.textContent = "Live public aggregate from this deployment, last 24 hours" +
      (gen ? " (generated " + gen + ")" : "") +
      ". Coarse totals only, with no per-site, user or IP data.";
  }

  function showSample() {
    finish();
    badge.textContent = "Sample data";
    tiles.hidden = true;
    note.textContent = "Sample data only. Live stats are not reachable from this page right now. The table below is illustrative.";
  }

  function load() {
    var seq = ++requestSeq;
    if (controller) { try { controller.abort(); } catch (e) {} }
    if (timer) { clearTimeout(timer); timer = null; }
    controller = typeof AbortController === "function" ? new AbortController() : null;
    panel.setAttribute("aria-busy", "true");
    refresh.disabled = true;
    badge.textContent = "Checking";
    tiles.hidden = true;
    note.textContent = "Loading live 24h public stats…";

    var opts = { method: "GET", mode: "cors", headers: { Accept: "application/json" }, cache: "no-store" };
    if (controller) opts.signal = controller.signal;
    var timeout = new Promise(function (_, reject) {
      timer = setTimeout(function () {
        if (controller) { try { controller.abort(); } catch (e) {} }
        reject(new Error("timeout"));
      }, TIMEOUT_MS);
    });

    Promise.race([fetch(endpoint, opts), timeout]).then(function (res) {
      if (!res || !res.ok) throw new Error("bad status");
      return res.json();
    }).then(function (data) {
      if (seq !== requestSeq) return;
      var values = {};
      for (var i = 0; i < FIELDS.length; i++) {
        var v = readNumber(data, FIELDS[i]);
        if (v === null) throw new Error("bad shape");
        values[FIELDS[i]] = v;
      }
      showLive(values, data.generated_at);
    }).catch(function () {
      if (seq !== requestSeq) return;
      showSample();
    });
  }

  panel.hidden = false;
  refresh.hidden = false;
  refresh.addEventListener("click", load);
  load();
})();
