/* SION Plain-Language Feature-Phone Captive Portal (ES5 compatible, <20 KB total) */
(function (root) {
  "use strict";

  var RTL_CODES = { ur: true, ks: true, sd: true };

  var ALL_LANGS = [
    ["en", "English"],
    ["hi", "हिन्दी (Hindi)"],
    ["kn", "ಕನ್ನಡ (Kannada)"],
    ["ta", "தமிழ் (Tamil)"],
    ["te", "తెలుగు (Telugu)"],
    ["mr", "मराठी (Marathi)"],
    ["bn", "বাংলা (Bengali)"],
    ["ml", "മലയാളം (Malayalam)"],
    ["gu", "ગુજરાતી (Gujarati)"],
    ["pa", "ਪੰਜਾਬੀ (Punjabi)"],
    ["or", "ଓଡ଼ିଆ (Odia)"],
    ["as", "অসমীয়া (Assamese)"],
    ["ur", "اردو (Urdu)"],
    ["ks", "کٲشُر (Kashmiri)"],
    ["sd", "سنڌي (Sindhi)"],
    ["kok", "कोंकणी (Konkani)"],
    ["mai", "मैथिली (Maithili)"],
    ["ne", "नेपाली (Nepali)"],
    ["brx", "बर' (Bodo)"],
    ["doi", "डोगरी (Dogri)"],
    ["mni", "ꯃꯩꯇꯩꯂꯣꯟ (Manipuri)"],
    ["sa", "संस्कृतम् (Sanskrit)"],
    ["sat", "ᱥᱟᱱᱛᱟᱲᱤ (Santali)"]
  ];

  var I18N = {
    en: { title: "SiON Air · Mesh & Low-Data", open: "Live Community Feed (Text-Only)", report: "Report Street Problem", send: "[0 / OK] Send Local Report", sms: "[*] SMS Backup", co: "[#] +1 Support" },
    hi: { title: "सियन · स्थानीय समुदाय", open: "मोहल्ला फ़ीड व मुद्दे (# से समर्थन)", report: "सड़क समस्या या संदेश भेजें", send: "[0 / OK] रिपोर्ट भेजें", sms: "[*] SMS बैकअप", co: "[#] +1 समर्थन" },
    kn: { title: "ಸಿಯಾನ್ · ಸ್ಥಳೀಯ ಸಮುದಾಯ", open: "ಬೀದಿ ಸುದ್ದಿ ಮತ್ತು ದೂರು (# ಬೆಂಬಲಿಸಿ)", report: "ಹೊಸ ರಸ್ತೆ / ನೀರಿನ ದೂರು", send: "[0 / OK] ವರದಿ ಕಳುಹಿಸಿ", sms: "[*] SMS ಬ್ಯಾಕಪ್", co: "[#] +1 ಬೆಂಬಲ" },
    ta: { title: "சியான் · உள்ளூர் சமூகம்", open: "தெரு செய்திகள் & புகார் (# ஆதரவு)", report: "புதிய தெரு புகார் அனுப்பு", send: "[0 / OK] புகார் அனுப்பு", sms: "[*] SMS காப்பு", co: "[#] +1 ஆதரவு" },
    te: { title: "సియాన్ · స్థానిక సంఘం", open: "వీధి వార్తలు & ఫిర్యాదులు (# మద్దతు)", report: "కొత్త సమస్య నివేదించండి", send: "[0 / OK] రిపోర్ట్ పంపండి", sms: "[*] SMS బ్యాకప్", co: "[#] +1 మద్దతు" },
    mr: { title: "सियन · स्थानिक समुदाय", open: "परिसर बातम्या व तक्रारी (# पाठिंबा)", report: "नवीन तक्रार किंवा माहिती पाठवा", send: "[0 / OK] तक्रार पाठवा", sms: "[*] SMS बॅकअप", co: "[#] +1 पाठिंबा" },
    bn: { title: "সিয়ন · স্থানীয় সমাজ", open: "পাড়ার খবর ও সমস্যা (# সমর্থন)", report: "নতুন সমস্যা বা বার্তা পাঠান", send: "[0 / OK] রিপোর্ট পাঠান", sms: "[*] SMS ব্যাকআপ", co: "[#] +1 সমর্থন" },
    ml: { title: "സിയോൺ · പ്രാദേശിക വേദി", open: "നാട്ടുവാർത്തകളും പരാതികളും (# പിന്തുണ)", report: "പുതിയ പരാതി അറിയിക്കുക", send: "[0 / OK] റിപ്പോർട്ട് അയയ്ക്കുക", sms: "[*] SMS ബാക്കപ്പ്", co: "[#] +1 പിന്തുണ" },
    gu: { title: "સિયન · સ્થાનિક સમાજ", open: "વિસ્તાર સમાચાર અને ફરિયાદ (# ટેકો)", report: "નવી સમસ્યા નોંધાવો", send: "[0 / OK] રિપોર્ટ મોકલો", sms: "[*] SMS બેકઅપ", co: "[#] +1 ટેકો" },
    pa: { title: "ਸੀਅਨ · ਮੁਹੱਲਾ ਸਾਂਝ", open: "ਇਲਾਕੇ ਦੀਆਂ ਖ਼ਬਰਾਂ (# ਸਮਰਥਨ)", report: "ਨਵੀਂ ਸ਼ਿਕਾਇਤ ਭੇਜੋ", send: "[0 / OK] ਰਿਪੋਰਟ ਭੇਜੋ", sms: "[*] SMS ਬੈਕਅੱਪ", co: "[#] +1 ਸਮਰਥਨ" },
    or: { title: "ସିଅନ୍ · ସ୍ଥାନୀୟ ସମାଜ", open: "ପଡ଼ା ଖବର ଓ ସମସ୍ୟା (# ସମର୍ଥନ)", report: "ନୂଆ ସମସ୍ୟା ପଠାନ୍ତୁ", send: "[0 / OK] ରିପୋର୍ଟ ପଠାନ୍ତୁ", sms: "[*] SMS ବ୍ୟାକଅପ୍", co: "[#] +1 ସମର୍ଥନ" },
    as: { title: "চিয়ন · স্থানীয় সমাজ", open: "চুবুৰীৰ খবৰ আৰু সমস্যা (# সমৰ্থন)", report: "নতুন সমস্যা জনাওক", send: "[0 / OK] প্ৰতিবেদন পঠিয়াওক", sms: "[*] SMS বেকআপ", co: "[#] +1 সমৰ্থন" },
    ur: { title: "سیون · مقامی کمیونٹی", open: "محلہ فیڈ اور مسائل (# تائید)", report: "نئی شکایت یا خبر بھیجیں", send: "[0 / OK] رپورٹ بھیجیں", sms: "[*] SMS بیک اپ", co: "[#] +1 تائید" },
    ks: { title: "سیون · مقامی برادری", open: "محلہ خبر تہ شکایت (# مدد)", report: "نو شکایت بھیجیو", send: "[0 / OK] رپورٹ بھیجیو", sms: "[*] SMS مدد", co: "[#] +1 مدد" },
    sd: { title: "سيون · مقامي سماج", open: "پاڙي جون خبرون (# حمايت)", report: "نئين شڪايت موڪليو", send: "[0 / OK] رپورٽ موڪليو", sms: "[*] SMS بيڪ اپ", co: "[#] +1 حمايت" },
    kok: { title: "सियन · वाडो समाज", open: "वाड्याची खबर व तक्रार (# तेंको)", report: "नवी तक्रार धाडात", send: "[0 / OK] रिपोर्ट धाडात", sms: "[*] SMS बॅकअप", co: "[#] +1 तेंको" },
    mai: { title: "सियन · टोल समाज", open: "टोलक खबर आ समस्या (# समर्थन)", report: "नव समस्या पठाउ", send: "[0 / OK] रिपोर्ट भेजूं", sms: "[*] SMS बैकअप", co: "[#] +1 समर्थन" },
    ne: { title: "सियन · स्थानीय समाज", open: "टोल समाचार र गुनासो (# समर्थन)", report: "नयाँ समस्या पठाउनुहोस्", send: "[0 / OK] रिपोर्ट पठाउनुहोस्", sms: "[*] SMS ब्याकअप", co: "[#] +1 समर्थन" },
    brx: { title: "सियन · गामि समाज", open: "गामिनि खौरां आरो समस्या (# मदद)", report: "गोदान खौरां दैथाय", send: "[0 / OK] रिपोर्ट दैथाय", sms: "[*] SMS बेकआप", co: "[#] +1 मदद" },
    doi: { title: "सियन · मोहल्ला समाज", open: "मोहल्ले दियां खबरां (# साथ)", report: "नमीं शिकायत भेजो", send: "[0 / OK] रिपोर्ट भेजो", sms: "[*] SMS बैकअप", co: "[#] +1 साथ" },
    mni: { title: "ꯁꯤꯌꯣꯟ · ꯂꯩꯀꯥꯏ ꯃꯤꯌꯥꯝ", open: "ꯂꯩꯀꯥꯏ ꯄꯥꯎ & ꯋꯥꯊꯣꯛ (# ꯃꯇꯦꯡ)", report: "ꯑꯅꯧꯕ ꯔꯤꯄꯣꯔ꯭ꯠ ꯊꯥꯎ", send: "[0 / OK] ꯔꯤꯄꯣꯔ꯭ꯠ ꯊꯥꯎ", sms: "[*] SMS ꯃꯇꯦꯡ", co: "[#] +1 ꯃꯇꯦꯡ" },
    sa: { title: "सियन् · स्थानीयसमाजः", open: "क्षेत्रवार्ताः समस्याश्च (# समर्थनम्)", report: "नूतनां समस्यां प्रेषयतु", send: "[0 / OK] आवेदनं प्रेषयतु", sms: "[*] SMS रक्षणम्", co: "[#] +1 समर्थनम्" },
    sat: { title: "ᱥᱤᱭᱚᱱ · ᱟᱹᱛᱩ ᱥᱚᱢᱟᱡᱽ", open: "ᱴᱚᱞᱟ ᱠᱷᱚᱵᱚᱨ (# ᱜᱚᱲᱚ)", report: "ᱱᱟᱶᱟ ᱨᱤᱯᱚᱴ ᱵᱷᱮᱡᱟ", send: "[0 / OK] ᱨᱤᱯᱚᱴ ᱵᱷᱮᱡᱟ", sms: "[*] SMS ᱜᱚᱲᱚ", co: "[#] +1 ᱜᱚᱲᱚ" }
  };

  var INDIA_STATES = [
    ["KA", "Karnataka", "tdr1v9q"], ["MH", "Maharashtra", "te7u15k"], ["DL", "Delhi (NCT)", "ttnfv2n"],
    ["TN", "Tamil Nadu", "tf3486m"], ["TG", "Telangana", "tep694p"], ["WB", "West Bengal", "tunb92k"],
    ["GJ", "Gujarat", "ts5e74m"], ["RJ", "Rajasthan", "tsj8b4k"], ["UP", "Uttar Pradesh", "tu1c92r"],
    ["KL", "Kerala", "t9vm48q"], ["AP", "Andhra Pradesh", "tg87r2m"], ["AR", "Arunachal Pradesh", "wh85m4k"],
    ["AS", "Assam", "wh22p6n"], ["BR", "Bihar", "tug7r5m"], ["CG", "Chhattisgarh", "tg63m8p"],
    ["GA", "Goa", "tdm7n4q"], ["HR", "Haryana", "ttnf13p"], ["HP", "Himachal Pradesh", "ttp486k"],
    ["JH", "Jharkhand", "tu55p7r"], ["MP", "Madhya Pradesh", "tsn8r4m"], ["MN", "Manipur", "wh51k3p"],
    ["ML", "Meghalaya", "wh0e82n"], ["MZ", "Mizoram", "w5g4r9k"], ["NL", "Nagaland", "wh64m2q"],
    ["OD", "Odisha", "tgsp64k"], ["PB", "Punjab", "tt5r62p"], ["SK", "Sikkim", "tuq6k5n"],
    ["TR", "Tripura", "w5ec29m"], ["UK", "Uttarakhand", "ttnx73k"], ["AN", "Andaman & Nicobar", "w1e6m4p"],
    ["CH", "Chandigarh", "ttnh49m"], ["DN", "Dadra & Nagar Haveli / Daman & Diu", "te7y42r"],
    ["JK", "Jammu & Kashmir", "ttb864n"], ["LA", "Ladakh", "ttd9p2k"], ["LD", "Lakshadweep", "t8ex47q"],
    ["PY", "Puducherry", "tf28m5k"]
  ];

  var DEFAULT_TICKETS = [
    { id: "issue-w148-01", area: "Bengaluru W148", role: "Resident", summary: "School gate drain overflow (3-Day Target)", cosigns: 42 },
    { id: "issue-dl-104", area: "New Delhi W104", role: "Visitor", summary: "Open trench near bus stop (4-Day Target)", cosigns: 19 }
  ];

  function truncateUtf8Bytes(str, maxBytes) {
    var out = "";
    var used = 0;
    for (var i = 0; i < str.length; i++) {
      var ch = str.charAt(i);
      var bLen = typeof TextEncoder !== "undefined"
        ? new TextEncoder().encode(ch).length
        : unescape(encodeURIComponent(ch)).length;
      if (used + bLen > maxBytes) break;
      out += ch;
      used += bLen;
    }
    return out;
  }

  function buildStructuredSmsPayload(wardId, ruleId, geohash7, summaryText) {
    var cleanGeo = String(geohash7 || "tdr1v9q").toLowerCase().replace(/[^0-9bcdefghjkmnpqrstuvwxyz]/g, "").slice(0, 7);
    if (cleanGeo.length < 7) {
      cleanGeo = (cleanGeo + "tdr1v9q").slice(0, 7);
    }
    var sanitized = String(summaryText || "").replace(/[|\r\n\u0000-\u001f\u007f]+/g, " ").trim();
    var utf8Summary = truncateUtf8Bytes(sanitized, 52);
    var cleanWard = String(wardId || "").replace(/[|\r\n\u0000-\u001f\u007f]+/g, "");
    var cleanRule = String(ruleId || "").replace(/[|\r\n\u0000-\u001f\u007f]+/g, "");
    return "CIVIC2|" + cleanWard + "|" + cleanRule + "|" + cleanGeo + "|" + utf8Summary;
  }

  function validateLoRa250Budget(summaryText) {
    var encoded = typeof TextEncoder !== "undefined"
      ? new TextEncoder().encode(summaryText)
      : { length: unescape(encodeURIComponent(summaryText)).length };
    return 198 + encoded.length <= 250;
  }

  function initDom() {
    if (typeof document === "undefined") return;

    var tickets = DEFAULT_TICKETS.slice();
    var selectedTicketIdx = 0;
    var focusIndex = 0;
    var statusEl = document.getElementById("status-box");
    var listEl = document.getElementById("ticket-list");
    var smsBox = document.getElementById("sms-box");
    var smsCode = document.getElementById("sms-payload");
    var selLangAll = document.getElementById("sel-lang-all");
    var selState = document.getElementById("sel-state");
    var inpArea = document.getElementById("inp-area");
    var bigBtn = document.getElementById("btn-big-text");

    for (var l = 0; l < ALL_LANGS.length; l++) {
      var lo = document.createElement("option");
      lo.value = ALL_LANGS[l][0];
      lo.textContent = ALL_LANGS[l][1];
      selLangAll.appendChild(lo);
    }
    for (var s = 0; s < INDIA_STATES.length; s++) {
      var so = document.createElement("option");
      so.value = INDIA_STATES[s][0];
      so.textContent = INDIA_STATES[s][1];
      selState.appendChild(so);
    }

    function currentGeo() {
      for (var s = 0; s < INDIA_STATES.length; s++) {
        if (INDIA_STATES[s][0] === selState.value) return INDIA_STATES[s][2];
      }
      return "tdr1v9q";
    }

    function currentWardId() {
      var slug = String(inpArea.value || "AREA").toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 10) || "AREA1";
      return "IN-" + selState.value + "-" + slug;
    }

    function renderTickets() {
      listEl.textContent = "";
      for (var i = 0; i < tickets.length; i++) {
        var t = tickets[i];
        var li = document.createElement("li");
        li.className = "ticket-item focusable";
        li.tabIndex = 0;
        li.setAttribute("data-ticket-idx", String(i));
        li.textContent = "[" + t.area + " · " + t.role + "] " + t.summary + " (" + t.cosigns + " supporters)";
        li.addEventListener("focus", (function (idx) {
          return function () { selectedTicketIdx = idx; };
        })(i));
        listEl.appendChild(li);
      }
    }

    function setLanguage(code) {
      var dict = I18N[code] || I18N.en;
      document.documentElement.lang = code;
      document.documentElement.dir = RTL_CODES[code] ? "rtl" : "ltr";
      document.getElementById("lbl-title").textContent = dict.title;
      document.getElementById("lbl-open-issues").textContent = dict.open;
      document.getElementById("lbl-new-report").textContent = dict.report;
      document.getElementById("btn-submit-lora").textContent = dict.send;
      document.getElementById("sk-left").textContent = dict.sms;
      document.getElementById("sk-right").textContent = dict.co;
      selLangAll.value = code;
      var btns = document.querySelectorAll(".lang-btn[data-lang]");
      for (var i = 0; i < btns.length; i++) {
        if (btns[i].getAttribute("data-lang") === code) {
          btns[i].classList.add("active");
        } else {
          btns[i].classList.remove("active");
        }
      }
    }

    function cosignSelected() {
      var target = tickets[selectedTicketIdx];
      if (!target) return;
      target.cosigns += 1;
      renderTickets();
      statusEl.textContent = "+1 Support added for " + target.area + " (" + target.cosigns + " total)!";
      if (typeof fetch === "function") {
        fetch("/api/v1/cosign", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ issue_id: target.id, geohash_7: currentGeo() })
        }).then(function (r) { return r.ok ? r.json() : null; }).then(function (data) {
          if (data && data.status === "cosigned_128b") {
            statusEl.textContent = "+1 Support saved on local community relay (" + data.spooled_cosigns_for_issue + " relay co-sign).";
          }
        }).catch(function () {});
      }
    }

    function showSmsBridge() {
      var rule = document.getElementById("sel-rule").value;
      var sum = document.getElementById("inp-sum").value || tickets[selectedTicketIdx].summary;
      smsCode.textContent = buildStructuredSmsPayload(currentWardId(), rule, currentGeo(), sum);
      smsBox.classList.remove("hidden");
      statusEl.textContent = "Offline SMS message ready to copy & send from any phone.";
    }

    function toggleBigText() {
      document.body.classList.toggle("big-text");
      bigBtn.classList.toggle("active");
    }

    var hasUserSubmitted = false;
    function refreshTicketsFromServer() {
      if (typeof fetch !== "function") return;
      fetch("/api/v1/tickets").then(function (r) { return r.ok ? r.json() : null; }).then(function (data) {
        if (data && data.tickets && data.tickets.length && !hasUserSubmitted) {
          tickets = data.tickets.concat(DEFAULT_TICKETS);
          renderTickets();
        }
      }).catch(function () {});
    }

    renderTickets();
    refreshTicketsFromServer();

    var airTabs = document.querySelectorAll(".air-tab[data-air]");
    function showAirSection(key) {
      var keys = ["feed", "civic", "polls", "shops", "chat"];
      for (var k = 0; k < keys.length; k++) {
        var sec = document.getElementById("air-sec-" + keys[k]);
        if (sec) sec.classList.toggle("hidden", keys[k] !== key);
      }
      for (var t = 0; t < airTabs.length; t++) {
        airTabs[t].classList.toggle("active", airTabs[t].getAttribute("data-air") === key);
      }
    }
    for (var at = 0; at < airTabs.length; at++) {
      airTabs[at].addEventListener("click", function () {
        showAirSection(this.getAttribute("data-air"));
      });
    }

    var feedList = document.getElementById("air-feed-list");
    function appendFeedLine(author, text) {
      if (!feedList) return;
      var li = document.createElement("li");
      li.className = "ticket-item";
      var strong = document.createElement("strong");
      strong.textContent = author + ": ";
      li.appendChild(strong);
      li.appendChild(document.createTextNode(text));
      feedList.appendChild(li);
    }
    function loadLiveTextFeed() {
      if (!feedList) return;
      feedList.textContent = "";
      appendFeedLine("SiON Air", "Local mesh ready — showing text-only community updates.");
      for (var ti = 0; ti < Math.min(tickets.length, 3); ti++) {
        appendFeedLine(tickets[ti].area, tickets[ti].summary + " (" + tickets[ti].cosigns + " supports)");
      }
      if (typeof WebSocket !== "function" || typeof location === "undefined") return;
      try {
        var proto = location.protocol === "https:" ? "wss:" : "ws:";
        var ws = new WebSocket(proto + "//" + location.host + "/relay");
        var seen = 0;
        var doneTimer = setTimeout(function () { try { ws.close(); } catch (err) {} }, 4000);
        ws.onopen = function () {
          ws.send(JSON.stringify(["REQ", "air-feed", { kinds: [1], limit: 10 }]));
        };
        ws.onmessage = function (ev) {
          try {
            var msg = JSON.parse(String(ev.data));
            if (msg[0] === "EVENT" && msg[2] && msg[2].content && seen < 10) {
              seen += 1;
              var txt = String(msg[2].content).slice(0, 200);
              var pk = String(msg[2].pubkey || "neighbor").slice(0, 6);
              appendFeedLine("Citizen " + pk, txt);
            } else if (msg[0] === "EOSE") {
              clearTimeout(doneTimer);
              ws.close();
            }
          } catch (err) {}
        };
        ws.onerror = function () { clearTimeout(doneTimer); };
      } catch (err) {}
    }
    loadLiveTextFeed();

    var langBtns = document.querySelectorAll(".lang-btn[data-lang]");
    for (var j = 0; j < langBtns.length; j++) {
      langBtns[j].addEventListener("click", function () {
        setLanguage(this.getAttribute("data-lang"));
      });
    }
    selLangAll.addEventListener("change", function () {
      setLanguage(this.value);
    });
    bigBtn.addEventListener("click", toggleBigText);

    document.getElementById("vmn-form").addEventListener("submit", function (e) {
      e.preventDefault();
      var rule = document.getElementById("sel-rule").value;
      var geo = currentGeo();
      var areaName = inpArea.value.trim() || "Local Street";
      var roleName = document.getElementById("sel-role").value === "visitor" ? "Visitor" : "Resident";
      var sum = document.getElementById("inp-sum").value;
      if (!validateLoRa250Budget(sum)) {
        statusEl.textContent = "Please shorten description to 52 characters or less for village relay.";
        return;
      }
      var newId = "issue-vmn-0" + (tickets.length + 1);
      hasUserSubmitted = true;
      tickets.unshift({ id: newId, area: areaName, role: roleName, summary: sum, cosigns: 1 });
      renderTickets();
      statusEl.textContent = "Report queued on local community relay for " + areaName + "!";
      if (typeof fetch === "function") {
        fetch("/api/v1/lora-ticket", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ statutory_rule_id: rule, geohash_7: geo, summary_utf8: sum })
        }).then(function (r) { return r.ok ? r.json() : null; }).then(function (data) {
          if (data && data.nostr_event_id) {
            statusEl.textContent = "Saved on local relay for " + areaName + " (ref " + String(data.nostr_event_id).slice(0, 8) + ").";
            hasUserSubmitted = false;
            refreshTicketsFromServer();
          }
        }).catch(function () {});
      }
    });

    document.addEventListener("keydown", function (ev) {
      var focusables = document.querySelectorAll(".focusable");
      if (!focusables.length) return;
      var tag = document.activeElement && document.activeElement.tagName;
      var inField = tag === "INPUT" || tag === "SELECT" || tag === "TEXTAREA";
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        focusIndex = (focusIndex + 1) % focusables.length;
        focusables[focusIndex].focus();
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        focusIndex = (focusIndex - 1 + focusables.length) % focusables.length;
        focusables[focusIndex].focus();
      } else if (ev.key === "#" && !inField) {
        ev.preventDefault();
        cosignSelected();
      } else if (ev.key === "*" && !inField) {
        ev.preventDefault();
        showSmsBridge();
      } else if (ev.key >= "1" && ev.key <= "5" && !inField) {
        var airKeys = ["feed", "civic", "polls", "shops", "chat"];
        showAirSection(airKeys[parseInt(ev.key, 10) - 1]);
      } else if (ev.key === "8" && !inField) {
        toggleBigText();
      }
    });
  }

  initDom();

  if (typeof module !== "undefined" && module.exports) {
    module.exports = {
      buildStructuredSmsPayload: buildStructuredSmsPayload,
      validateLoRa250Budget: validateLoRa250Budget,
      I18N: I18N
    };
  } else {
    root.CivicVmnPortal = {
      buildStructuredSmsPayload: buildStructuredSmsPayload,
      validateLoRa250Budget: validateLoRa250Budget
    };
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
