"use strict";
const { invoke } = window.__TAURI__.core;
const win = window.__TAURI__.window.getCurrentWindow();
const $ = (id) => document.getElementById(id);
const NS = "http://www.w3.org/2000/svg";

/* Every string reaches the page as text, never as HTML: names come from files on disk. */
function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "class") e.className = v;
    else if (k.startsWith("aria-") || k === "title" || k === "role") e.setAttribute(k, v);
    else e[k] = v;
  }
  for (const c of kids.flat()) if (c != null && c !== false) e.append(c);
  return e;
}
function ic(name, cls = "", filled = false) {
  const [size, ...ds] = ICONS[name][filled ? 1 : 0];
  const s = document.createElementNS(NS, "svg");
  s.setAttribute("viewBox", `0 0 ${size} ${size}`);
  s.setAttribute("class", "i " + cls);
  s.setAttribute("aria-hidden", "true");
  for (const d of ds) { const p = document.createElementNS(NS, "path"); p.setAttribute("d", d); s.append(p); }
  return s;
}
const btn = (c, g, t, f, o = {}) => el("button", { class: c, onclick: f, ...o }, g && ic(g), t && el("span", {}, t));
const icon = (g, t, f) => btn("s", g, "", f, { title: t, "aria-label": t });
const path = (p) => el("span", { class: "sub path", title: p }, p);
const badge = (k, t) => el("span", { class: "badge " + k }, t);
const sw = (t, on, f, dis = false) => el("label", { class: "sw" }, el("input", { type: "checkbox", role: "switch", checked: on, disabled: dis, onchange: (e) => f(e.target.checked), "aria-label": t }));
const row = (g, t, d, ...c) => el("div", { class: "row item" }, typeof g === "string" ? ic(g, "ic") : g, el("div", { class: "grow" }, el("div", { class: "t1" }, t), d && el("div", { class: "sub" }, d)), ...c);
const group = (...k) => el("div", { class: "card group" }, ...k);
const empty = (g, t, s, ...k) => el("div", { class: "empty" }, ic(g), el("div", { class: "t1" }, t), el("div", { class: "sub" }, s), ...k);

let cleanInfo = null;
let S = null, page = "home", toastT, gamesList = null, tw = null, facts = null, evs = [], cats = [];
const open = new Set();
/* Expander that survives re-rendering. */
function exp(key, title, ...kids) {
  return el("details", { open: open.has(key), ontoggle: (e) => (e.target.open ? open.add(key) : open.delete(key)) },
    el("summary", {}, el("span", { class: "grow" }, title), ic("down", "chev")), el("div", { class: "body" }, ...kids));
}
function toast(t) {
  $("toast").textContent = t; $("toast").hidden = false;
  clearTimeout(toastT); toastT = setTimeout(() => ($("toast").hidden = true), 5000);
}
async function call(name, args, done) {
  try { const r = await invoke(name, args); if (done) toast(done); await refresh(true); return r; }
  catch (e) { toast(String(e)); await refresh(true); }
}
/* Safe choice focused; Esc means no. */
function ask(title, text, yes, danger) {
  return new Promise((ok) => {
    const d = $("dlg");
    d.querySelector("h3").textContent = title; d.querySelector("p").textContent = text;
    const no = btn("b", null, "إلغاء", () => d.close("no"));
    d.querySelector("footer").replaceChildren(btn(danger ? "p danger" : "p", null, yes, () => d.close("yes")), no);
    d.onclose = () => ok(d.returnValue === "yes");
    d.returnValue = ""; d.showModal(); no.focus();
  });
}

const pages = { protect: ["الحالة", "shield", protectPage], apps: ["البرامج المعزولة", "app", appsPage], act: ["الحجر والسجل", "record", activity], set: ["الإعدادات", "set", settings] };
function nav() {
  $("nav").replaceChildren(...Object.entries(pages).map(([k, [t, g]]) => {
    const on = k === page;
    return el("button", { class: k === "set" ? "push" : "", "aria-label": t, title: t, "aria-current": on ? "page" : "false", onclick: () => go(k) }, ic(g, "", on), el("span", {}, t),
      k === "act" && S && S.quarantine.length > 0 && el("span", { class: "count" }, String(S.quarantine.length)));
  }));
}
async function go(p) {
  page = p; await refresh(true);
  document.querySelector("main").scrollTop = 0;
  const e = $("page"); e.classList.remove("in"); void e.offsetWidth; e.classList.add("in");
}

/* ---------- protection (from Hisn) ---------- */
let progs = [], zones = [], tele = null, advice = [], boostTools = null, abResult = null, def, defAge = null, allowed = [];
const base = (p) => p.split("\\").pop();
const tr = (r) => r.startsWith("Defender:") ? "كشفه Defender: " + r.slice(9).trim()
  : r.includes("double extension") ? "برنامج متنكر كمستند"
  : r.includes("downloaded") ? "بلا ناشر معروف ومحمّل من الإنترنت"
  : r.includes("modified after") ? "عُدّل بعد توقيعه الأصلي"
  : r.includes("replaces a Windows") ? "مكتبة تحل محل ملف من Windows: غالباً كراك أو تعديل للعبة، وأحياناً فيروس"
  : r.includes("unsigned") ? "بلا ناشر معروف"
  : r.includes("text-direction") ? "اسم فيه رموز خفية"
  : r.includes("rarely") ? "نوع ملف نادراً ما يكون سليماً" : r;

/* [kind, icon, title, text, button] for the protection state, worst first. */
function protectState() {
  const y = S.system, bad = y.items.filter((i) => i.bad).length, sus = y.items.length - bad;
  return y.progress.running ? ["off", "scan", "جاري فحص الجهاز", y.progress.stage === 1 ? "فحص Defender السريع للذاكرة وبرامج بدء التشغيل." : `فحصنا ${y.progress.files.toLocaleString("ar")} ملف…`, null]
    : bad ? ["bad", "shieldbad", `${bad} ملف خبيث لم يُحجر`, "انقله إلى الحجر من صفحة الحماية.", page === "protect" ? null : btn("p", null, "عرض", () => go("protect"))]
    : def === false ? ["warn", "shieldbad", "حماية Windows مطفأة", "شغّل الحماية اللحظية في Defender، فحصن لا يعوّضها.", btn("p", null, "فتح أمان Windows", () => call("open_security"))]
    : defAge != null && defAge > 3 ? ["warn", "shieldbad", `تعريفات Defender عمرها ${defAge} أيام`, "التعريفات القديمة لا تعرف الفيروسات الجديدة. حدّثها الآن.", btn("p", "sync", "تحديث الآن", async () => { toast("جاري تحديث التعريفات…"); await call("defender_update", {}, "حُدّثت تعريفات Defender"); checkDefender(); })]
    : !y.sig_count && !y.sig_busy ? ["warn", "shieldbad", "قاعدة بصمات الفيروسات غير منزّلة", "حصن يتعرف بها على ملايين الفيروسات المعروفة حتى بدون Defender. التنزيل مرة واحدة (حوالي 200 ميجا) ثم تحديث يومي صغير.", btn("p", "down", "تنزيل الآن", sigUpdate)]
    : !y.last ? ["warn", "shieldbad", "لم يُفحص الجهاز بعد", "افحصه مرة، وبعدها نراقب كل برنامج جديد تلقائياً.", btn("p", "scan", "افحص الآن", () => call("sys_scan"))]
    : !S.watching ? ["warn", "shieldbad", "المراقبة متوقفة", "البرامج الجديدة لا تُفحص تلقائياً.", btn("p", null, "الإعدادات", () => go("set"))]
    : sus ? ["warn", "shield", `${sus} ملف مشبوه`, "لم نوقفها. شغّلها معزولة من حصن أو من قائمة الزر الأيمن.", page === "protect" ? null : btn("p", null, "عرض", () => go("protect"))]
    : allowed.length ? ["warn", "shieldbad", "تهديدات مسموحة في Defender", "سمحت سابقاً بـ: " + allowed.join("، ") + ". لن يكشفها الفحص.", btn("p", null, "مراجعة", () => call("open_security"))]
    : ["ok", "shield", "جهازك تحت المراقبة", "كل برنامج جديد يصل لأقراصك يُفحص تلقائياً.", null];
}
async function sigUpdate() {
  toast("جاري تنزيل قاعدة البصمات… قد يأخذ بضع دقائق.");
  const m = await call("sigdb_update");
  if (m) toast(m);
}
function protectHero() {
  const [k, g, t, s, b] = protectState();
  return el("div", { class: "hero " + k }, el("div", { class: "disc" }, ic(g, "", true)), el("div", { class: "grow" }, el("h1", {}, t), el("div", { class: "sub big" }, s)), b);
}
async function enter(r) {
  if (await ask("الانتقال لشاشة البرنامج؟", "للرجوع: Ctrl+Alt+Home أو الزر أعلى الشاشة.\n\nسترجع تلقائياً بعد 15 ثانية إن لم تضغط «ابقَ هنا».\n\nلا تكتب فيها كلمة مرور مهمة: البرنامج يرى ما تكتبه داخل شاشته.", "انتقال")) call("enter_screen", { id: r.id });
}
const runningBox = (r) => el("div", { class: "card row" }, ic("shield", "ic", true), el("div", { class: "grow" }, el("div", { class: "t1" }, base(r.path)), el("div", { class: "sub" }, (r.private ? "شاشة منفصلة" : "على شاشتك") + " · " + (r.net ? "الإنترنت مسموح" : "بلا إنترنت"))),
  r.private && btn("p", "desk", "انتقال", () => enter(r)), btn("b", "stop", "إيقاف", () => call("stop", { id: r.id })));
const ruleText = {
  "injects code into other programs": "يحقن كوداً في برامج أخرى",
  "hollows out another program": "يتنكر داخل برنامج آخر",
  "records the keyboard": "يسجّل ما تكتبه",
  "downloads and runs files": "ينزّل ملفات ويشغّلها",
  "hides from analysis": "يتهرب من الفحص",
  "encrypts files in bulk": "يشفّر الملفات بالجملة",
  "hides which functions it uses": "يخفي ما يفعله",
  "packed with a tool that hides its contents": "مضغوط بأداة تخفي محتواه",
  "code that rewrites itself": "كود يعدّل نفسه",
  "encrypted code": "كود مشفّر",
  "deletes Windows restore copies (ransomware)": "يحذف نسخ الاسترجاع (فدية)",
  "disables Windows recovery (ransomware)": "يعطّل استرجاع Windows (فدية)",
  "deletes backups (ransomware)": "يحذف النسخ الاحتياطية (فدية)",
  "writes to the raw disk": "يكتب على القرص مباشرة",
  "turns off Defender": "يطفي Defender",
  "hides itself from Defender": "يستثني نفسه من Defender",
  "turns off the firewall": "يطفي الجدار الناري",
  "reads saved browser passwords": "يقرأ كلمات المرور المحفوظة",
  "looks for crypto wallets": "يبحث عن محافظ العملات",
  "steals Discord sessions": "يسرق جلسة Discord",
  "steals Telegram sessions": "يسرق جلسة Telegram",
  "adds itself to startup": "يضيف نفسه لبدء التشغيل",
  "creates scheduled tasks": "ينشئ مهام مجدولة",
  "runs hidden PowerShell": "يشغّل PowerShell مخفي",
  "deletes itself after running": "يحذف نفسه بعد التشغيل",
  "sends data to a Telegram bot": "يرسل بيانات لبوت Telegram",
  "sends data to a Discord webhook": "يرسل بيانات لـ Discord",
  "downloads commands from Pastebin": "ينزّل أوامر من Pastebin",
};
const shortReason = (r) => r.startsWith("rules: ") ? ruleText[r.slice(7)] || r.slice(7)
  : r === "locked" ? "مقفل: من الإنترنت بلا توقيع"
  : r.startsWith("loads ") ? "يحمّل مكتبة مشبوهة: " + r.slice(6)
  : r.startsWith("startup: hidden") ? "PowerShell مخفي عند الإقلاع"
  : r === "startup: mshta" ? "mshta عند الإقلاع"
  : r.includes("runs a file from a user folder") ? "يشغّل ملفاً من مجلد المستخدم"
  : r.includes("from a temporary folder") ? "يبدأ من مجلد مؤقت"
  : r.includes("unsigned program in a user folder") ? "بلا توقيع ويبدأ مع Windows"
  : r.startsWith("running:") ? "يعمل من مجلد مؤقت بلا توقيع"
  : r.startsWith("hosts: blocks") ? "يحجب " + r.slice(14)
  : r.startsWith("hosts: redirects") ? "يحوّل " + r.slice(17).replace(" to ", " إلى ")
  : r.includes("Windows library") ? "ينتحل مكتبة Windows" : r.includes("double extension") ? "امتداد مزدوج" : r.includes("modified after") ? "معدّل بعد توقيعه" : r.includes("text-direction") ? "اسم فيه رموز خفية" : r.includes("rarely") ? "نوع ملف نادر" : r.startsWith("Defender") ? r.replace("Defender: ", "") : tr(r);
async function unstart(i) {
  if (!(await ask("إزالته من بدء التشغيل؟", i.name + "\nلن يبدأ مع Windows بعد الآن. البرنامج نفسه يبقى في مكانه.", "إزالة"))) return;
  const m = await call("sys_disable_startup", { id: i.key });
  if (m) toast(m);
}
function itemMenu(i, anchor) {
  menu(anchor, el("div", { class: "mh" }, el("div", { class: "t1", dir: "auto" }, i.name), el("span", { class: "sub path", title: i.detail || i.path }, i.detail || i.path)), [
    i.kind === "startup" && ["power", "إزالة من بدء التشغيل", () => unstart(i)],
    ["open", "عرض في المجلد", () => call("reveal", { path: i.path })],
    i.exe && !i.bad && i.running && ["play", "تشغيل نسخة معزولة بجانبه", () => call("launch", { path: i.path })],
    ["box", "نقل إلى الحجر", async () => { if (await ask("نقل إلى الحجر؟", i.name + "\nقد يتوقف البرنامج عن العمل. تقدر تسترجعه من «الحجر والسجل».", "حجر")) call("q_add", { path: i.path }, "نُقل إلى الحجر"); }, i.bad],
    !i.bad && ["ok", "أثق به", async () => { if (await ask("تثق به؟", i.name + "\nلن ننبهك عنه مرة أخرى.", "أثق به")) call("sys_trust", { path: i.key }); }],
  ]);
}
function sysItem(i) {
  const dir = i.path.split("\\").slice(0, -1).join("\\");
  const more = icon("more", "خيارات " + i.name, (e) => itemMenu(i, e.currentTarget));
  const main = i.bad && i.kind !== "hosts" ? btn("p", "box", "حجر", () => call("q_add", { path: i.path }, "نُقل إلى الحجر"))
    : i.kind === "startup" ? btn("p", "power", "إزالة من بدء التشغيل", () => unstart(i))
    : i.kind === "hosts" ? btn("b", "open", "عرض الملف", () => call("reveal", { path: i.path }))
    : !i.exe ? null
    : i.running ? btn("p", "play", "أوقفه وأعد تشغيله معزولاً", async () => { if (await ask("إيقافه وتشغيله معزولاً؟", i.name + "\nسيُغلق الآن وقد تضيع أي بيانات غير محفوظة فيه، ثم يعود داخل الحاوية بلا وصول لملفاتك أو الإنترنت.", "إيقاف وإعادة")) { toast("جاري الإيقاف ثم التشغيل المعزول…"); call("sys_restart_isolated", { path: i.path }); } })
    : btn("b", "play", "تشغيل معزول", async () => { toast("جاري الفحص ثم التشغيل…"); await call("launch", { path: i.path }); });
  return el("div", { class: "row item finding", oncontextmenu: (e) => { e.preventDefault(); itemMenu(i, more); } },
    el("div", { class: "fic " + (i.bad ? "bad" : "warn") }, ic(i.kind === "startup" ? "power" : i.kind === "hosts" ? "globe" : i.bad ? "bad" : i.exe ? "app" : "file", "", true)),
    el("div", { class: "grow" },
      el("div", { class: "row tight tags" }, el("span", { class: "t1", dir: "auto" }, i.name), ...i.reasons.slice(0, 2).map((r) => badge(i.bad ? "bad" : "warn", shortReason(r))), i.reasons.length > 2 && el("span", { class: "badge", title: i.reasons.slice(2).map(shortReason).join("، ") }, "+" + (i.reasons.length - 2)), i.running && badge("off", "يعمل الآن")),
      el("span", { class: "sub path", title: i.detail || dir }, i.kind === "startup" ? "يبدأ مع Windows · " + (i.detail || dir) : i.kind === "hosts" ? "ملف hosts: يتحكم في وجهة المواقع" : dir)),
    main, more);
}
function stat(g, k, v, s) {
  return el("div", { class: "stat" }, el("div", { class: "row tight", style: "gap:8px" }, ic(g, "ic " + (k === "bad" ? "cbad" : k === "warn" ? "cwarn" : k === "ok" ? "cok" : "cdim"), k !== "off"), el("span", { class: "sub" }, s)), el("div", { class: "v" }, v));
}
function protectPage() {
  const y = S.system, p = y.progress;
  const fact = (k, t, s) => row(k === "ok" ? "ok" : k === "warn" ? "warn" : "bad", t, s, badge(k, k === "ok" ? "محمي" : k === "warn" ? "جزئي" : "غير محمي"));
  const ago = (t) => { const m = Math.round((Date.now() / 1000 - t) / 60); return m < 1 ? "الآن" : m < 60 ? `قبل ${m} دقيقة` : m < 1440 ? `قبل ${Math.round(m / 60)} ساعة` : `قبل ${Math.round(m / 1440)} يوم`; };
  const bad = y.items.filter((i) => i.bad), sus = y.items.filter((i) => !i.bad);
  const [k, g, t, sub, act] = protectState();
  const scanBtn = btn(act ? "b" : "p", "scan", p.running ? "جاري الفحص…" : "فحص شامل", () => call("sys_scan"), { disabled: p.running });
  return [S.update && updateCard(),
    el("div", { class: "hero " + k }, el("div", { class: "disc" }, ic(g, "", true)), el("div", { class: "grow" }, el("h1", {}, t), el("div", { class: "sub big" }, sub)),
      el("div", { class: "row", style: "gap:8px" }, act && !y.last ? null : act, scanBtn)),
    p.running && el("div", { class: "card" }, el("div", { class: "row tight" }, el("span", { class: "grow t1" }, p.stage === 1 ? "فحص Defender السريع" : `فحص الأقراص · ${p.files.toLocaleString("ar")} ملف`), el("span", { class: "sub" }, p.stage === 1 ? "1 من 2" : "2 من 2")), p.at && el("span", { class: "sub path" }, p.at), el("div", { class: "prog" })),
    el("div", { class: "stats" },
      stat("scan", y.last ? "ok" : "warn", y.last ? ago(y.last) : "لم يُفحص", "آخر فحص"),
      stat("lock", y.sig_busy ? "off" : y.sig_count ? "ok" : "warn", y.sig_busy ? "يُحدَّث…" : y.sig_count ? (y.sig_count / 1e6).toFixed(1) + " مليون" : "غير منزّلة", "بصمات فيروسات معروفة"),
      stat("eye", S.watching ? "ok" : "warn", S.watching ? "تعمل" : "متوقفة", "المراقبة التلقائية"),
      stat("shield", def === false ? "bad" : defAge > 3 ? "warn" : def ? "ok" : "off", def === false ? "مطفأ" : defAge == null ? "—" : defAge === 0 ? "محدّث اليوم" : `قبل ${defAge} يوم`, "تعريفات Defender")),
    S.running.length > 0 && el("h2", {}, "يعمل الآن معزولاً"), ...S.running.map(runningBox),
    bad.length > 0 && el("h2", {}, `خبيث (${bad.length})`), bad.length > 0 && el("div", { class: "card group" }, ...bad.map(sysItem)),
    sus.length > 0 && el("div", { class: "h2" }, el("h2", {}, `للمراجعة (${sus.length})`), el("span", { class: "sub" }, "مشبوه لا يعني خبيث. لم نوقف شيئاً.")),
    ...[["startup", "يبدأ مع Windows"], ["process", "يعمل الآن"], ["hosts", "ملف hosts"], ["", "ملفات"]].flatMap(([k, t]) => {
      const list = sus.filter((i) => i.kind === k);
      return list.length && sus.length > list.length ? [el("div", { class: "sub", style: "margin:10px 0 4px" }, t), el("div", { class: "card group" }, ...list.map(sysItem))] : list.length ? [el("div", { class: "card group" }, ...list.map(sysItem))] : [];
    }),
    !bad.length && !sus.length && y.last && el("div", { class: "card" }, empty("shield", "لا شيء يحتاج انتباهك", "حصن يفحص كل برنامج جديد يصل لمجلدك الشخصي وأقراصك الأخرى.")),
    el("div", { class: "card only", style: "margin-top:12px" }, exp("watch", "ماذا يراقب حصن؟",
      row(ic("ok", "ic cok", true), "كل برنامج جديد", "في مجلدك الشخصي وأقراصك الأخرى: يُقارن بقاعدة البصمات ويفحصه Defender لحظة وصوله."),
      row(ic("ok", "ic cok", true), "الفيروسات الجديدة", "محرك قواعد حصن يقرأ البرنامج بدون تشغيله: هل يحقن كوداً، يسجّل الكيبورد، يسرق كلمات المرور، يحذف نسخ الاسترجاع… والخطير يُقفل ويعمل معزولاً."),
      row(ic("ok", "ic cok", true), "حتى بدون Defender", "قاعدة بصمات حصن الخاصة (VirusShare) تتحدّث يومياً، وعلامات الخطر والقفل والعزل تعمل وحدها."),
      row(ic("ok", "ic cok", true), "البرامج الغريبة", "برنامج جديد من الإنترنت بلا توقيع يُقفل ويعمل معزولاً دائماً، حتى من Explorer."),
      row(ic("ok", "ic cok", true), "بدء التشغيل", "أي برنامج يضيف نفسه للتشغيل مع Windows أو كمهمة مجدولة، خلال دقيقة."),
      row(ic("ok", "ic cok", true), "العمليات الغريبة", "برامج بلا توقيع تعمل من مجلد مؤقت أو التنزيلات."),
      row(ic("ok", "ic cok", true), "ملف hosts", "إذا حجب تحديثات الحماية أو حوّل مواقع معروفة لعنوان آخر."),
      row(ic("ok", "ic cok", true), "فحص شامل أسبوعي", "يتوقف أثناء اللعب، وفحص الملفات الجديدة ينتظر حتى تنتهي.")),
      exp("facts", "ماذا تحمي العزلة؟",
      fact("ok", "ملفاتك الشخصية", "البرنامج المعزول لا يرى إلا مجلده."),
      fact("ok", "الإنترنت", "مقطوع إلا إذا سمحت."),
      fact("ok", "التشغيل التلقائي والمهام المجدولة", "ممنوعان."),
      fact("warn", "الكيبورد والشاشة والماوس", "مع «شاشة منفصلة» فقط."),
      fact("warn", "الفتح من Explorer", "الضغط المزدوج لا يعزل. استخدم «تشغيل معزول في حصن» من قائمة الزر الأيمن."))),
    el("div", { class: "sub", style: "margin-top:12px" }, "مجلدات الألعاب لا تُفحص ولا تُعزل، حتى لا يتعارض حصن مع أنظمة Anti-cheat.")];
}
function progMenu(p, anchor) {
  menu(anchor, el("div", { class: "mh" }, el("div", { class: "t1", dir: "auto" }, p.name), el("span", { class: "sub path", title: p.path }, p.path)), [
    ["open", "عرض في المجلد", () => call("reveal", { path: p.path })],
    ["shield", p.strict ? "إلغاء العزل الأشد" : "عزل أشد (قد يمنع البرنامج من العمل)", () => savePerm(p, { strict: !p.strict })],
    p.added && ["del", "إزالة من القائمة", () => call("prog_remove", { path: p.path }), true],
    p.locked && ["ok", "إلغاء القفل (أثق به)", async () => { if (await ask("إلغاء القفل؟", p.name + "\nسيعمل بعدها بشكل عادي خارج العزل، بكامل الوصول لملفاتك والإنترنت.", "إلغاء القفل", true)) call("sys_unlock", { path: p.path }, "أُلغي القفل"); }],
  ]);
}
async function savePerm(p, c) {
  const n = { path: p.path, net: p.net, write: p.write, strict: p.strict, screen: p.screen, ...c };
  if (c.net && !(await ask("السماح بالإنترنت؟", `سيقدر ${p.name} على إرسال أي شيء يراه.\n\nيُلغى السماح إذا تغيّر الملف.`, "السماح"))) return;
  if (c.write && !(await ask("السماح بالحفظ في مجلده؟", `سيقدر ${p.name} على تعديل كل الملفات في مجلده.`, "السماح"))) return;
  if (c.screen === false && !(await ask("إلغاء الشاشة المنفصلة؟", `قد يقدر ${p.name} على مراقبة ما تكتبه وتصوير شاشتك.`, "إلغاء الحماية", true))) return;
  call("set_perm", n, "تُطبّق عند التشغيل القادم");
}
/* A permission as a small square toggle: lit when allowed, so the card reads as what the program can do. */
const perm = (g, t, on, f) => el("button", { class: "perm" + (on ? " on" : ""), "aria-pressed": String(on), title: t, "aria-label": t, onclick: f }, ic(g));
const progIcons = new Map();
function progIcon(p) {
  const box = el("div", { class: "picon " + (p.bad ? "bad" : p.reasons.length ? "warn" : "") }, ic("app", "", true));
  const put = (src) => { if (src) box.replaceChildren(el("img", { src, alt: "" })); };
  if (progIcons.has(p.path)) put(progIcons.get(p.path));
  else invoke("prog_icon", { path: p.path }).then((x) => { progIcons.set(p.path, x); put(x); }).catch(() => progIcons.set(p.path, null));
  return box;
}
function program(p) {
  const why = p.bad ? "ملف خبيث" : "";
  const live = S.running.find((r) => r.path.toLowerCase() === p.path.toLowerCase());
  const start = async () => {
    toast("جاري الفحص ثم التشغيل…");
    const changed = await call("launch", { path: p.path });
    if (changed) toast("تغيّر الملف منذ آخر مرة، فأُلغيت صلاحياته المحفوظة.");
    else if (changed === false && p.screen) toast("يعمل في شاشة منفصلة. اضغط «انتقال» لرؤيته.");
  };
  const more = icon("more", "خيارات " + p.name, (e) => progMenu(p, e.currentTarget));
  const tag = p.bad ? badge("bad", "خبيث") : p.reasons.length ? badge("warn", shortReason(p.reasons[0])) : badge("off", "أضفته");
  const status = live ? (live.private ? "يعمل في شاشة منفصلة" : "يعمل الآن") : [p.net ? "إنترنت" : "بلا إنترنت", p.screen ? "شاشة منفصلة" : null, p.write ? "يحفظ" : "قراءة فقط"].filter(Boolean).join(" · ");
  return el("div", { class: "pcard" + (live ? " live" : ""), title: p.path, oncontextmenu: (e) => { e.preventDefault(); progMenu(p, more); } },
    el("div", { class: "top" }, progIcon(p), el("div", { class: "grow" }), more),
    el("div", { class: "name", dir: "auto" }, p.name),
    el("div", { class: "row tight", style: "gap:6px; min-height:20px" }, tag),
    el("div", { class: "sub st" }, status),
    el("div", { class: "perms" },
      perm("net", p.net ? "الإنترنت مسموح، اضغط للمنع" : "الإنترنت ممنوع، اضغط للسماح", p.net, () => savePerm(p, { net: !p.net })),
      perm("desk", p.screen ? "شاشة منفصلة، اضغط للإلغاء" : "على شاشتك، اضغط لتشغيله في شاشة منفصلة", p.screen, () => savePerm(p, { screen: !p.screen })),
      perm("edit", p.write ? "يقدر يحفظ في مجلده، اضغط للمنع" : "للقراءة فقط، اضغط للسماح بالحفظ", p.write, () => savePerm(p, { write: !p.write }))),
    el("div", { class: "acts" },
      why ? badge(p.bad ? "bad" : "warn", why)
        : live ? [live.private && btn("b", "desk", "انتقال", () => enter(live)), btn("b", "stop", "إيقاف", () => call("stop", { id: live.id }))]
        : btn("p", "play", "تشغيل معزول", start)));
}
/* Installers and crash reporters are rarely what the user wants to start. */
const helperExe = (p) => /\\_?(commonredist|redist|_redist|support)\\/i.test(p.path) || /(crash|handler|redist|unins|setup|dxweb|vc_|prereq|helper|ffmpeg|browser)/i.test(p.name);
let ptab = "all";
function appsPage() {
  const kinds = { all: ["الكل", () => true], locked: ["مقفلة", (p) => p.locked], flag: ["مشبوهة", (p) => !p.locked && (p.bad || p.reasons.length > 0)], added: ["أضفتها", (p) => p.added] };
  const avail = Object.entries(kinds).filter(([k, [, f]]) => k === "all" || progs.some(f));
  if (!avail.some(([k]) => k === ptab)) ptab = "all";
  const shown = progs.filter(kinds[ptab][1]).filter((p) => ptab !== "all" || !helperExe(p) || p.reasons.length);
  const hidden = ptab === "all" ? progs.filter((p) => helperExe(p) && !p.reasons.length) : [];
  const order = (a, b) => (b.bad - a.bad) || (b.reasons.length > 0) - (a.reasons.length > 0) || a.name.localeCompare(b.name);
  return [
    el("div", { class: "hero" }, el("div", { class: "disc" }, ic("app", "", true)), el("div", { class: "grow" }, el("h1", {}, "البرامج المعزولة"), el("div", { class: "sub big" }, "تعمل داخل حاوية: لا ترى ملفاتك ولا الإنترنت إلا بإذنك.")),
      el("div", { class: "row tight" },
        btn("b", "add", "عزل مجلد", async () => { if (await call("zone_add")) toast("تم عزل المجلد وقفل برامجه"); }),
        btn("p", "add", "إضافة برنامج", () => call("prog_add")))),
    zones.length > 0 && [
      el("div", { class: "sec" }, "المجلدات المعزولة"),
      group(...zones.map((z) => row("shield", base(z) || z, z,
        el("div", { class: "row tight" },
          btn("b", null, "فتح", () => call("reveal", { path: z })),
          btn("b", null, "إزالة العزل", async () => { if (await ask("إزالة العزل عن المجلد؟", "سيُفك قفل البرامج داخل:\n" + z, "إزالة العزل")) await call("zone_remove", { path: z }, "أُزيل العزل عن المجلد"); }))))),
    ],
    S.running.length > 0 && el("div", { class: "sub", style: "margin-bottom:8px" }, `${S.running.length} يعمل الآن معزولاً`),
    progs.length === 0 ? el("div", { class: "card" }, empty("app", "لا توجد برامج بعد", "البرامج المشبوهة تظهر هنا تلقائياً، وتقدر تضيف أي برنامج لا تثق به.\nأو اضغط عليه بالزر الأيمن في Explorer واختر «تشغيل معزول في حصن»."))
    : [avail.length > 2 && el("div", { class: "tabs" }, ...avail.map(([k, [t, f]]) => el("button", { class: "tab", "aria-selected": String(k === ptab), onclick: () => { ptab = k; refresh(); } }, t, el("span", { class: "count" }, String(progs.filter(f).length))))),
      el("div", { class: "pgrid" }, ...shown.sort(order).map(program)),
      hidden.length > 0 && el("div", { class: "card only tightcard", style: "margin-top:12px" }, exp("helpers", `أدوات مساعدة (${hidden.length})`, el("div", { class: "pgrid", style: "padding:12px" }, ...hidden.map(program)))),
      el("div", { class: "sub", style: "margin-top:12px" }, "الأزرار الصغيرة: الإنترنت، الشاشة المنفصلة، الحفظ. المضيئة مسموحة. الصلاحيات تُلغى تلقائياً إذا تغيّر الملف.")]];
}
async function checkDefender() { try { const d = await invoke("defender"); def = d.rtp; defAge = d.age; } catch { def = null; } try { allowed = await invoke("allowed_threats"); } catch {} if (page === "home" || page === "protect") refresh(); }
async function checkDefender() { try { const d = await invoke("defender"); def = d.rtp; defAge = d.age; } catch { def = null; } try { allowed = await invoke("allowed_threats"); } catch {} if (page === "protect") refresh(); }
function updateCard() {
  const u = S.update;
  return el("div", { class: "card" }, row(ic("sync", "ic cacc", true), "يتوفر تحديث: حصن " + u.version, u.notes.split("\n")[0] || null,
    btn("p", "sync", "تحديث", async () => { if (await ask("تحديث حصن؟", "سيُغلق حصن ويعود بعد التثبيت.\n\n" + u.notes, "تحديث")) call("update_install"); }, { disabled: u.busy })), u.busy && el("div", { class: "prog" }));
}
/* Fluent menu flyout; closes on outside click, Esc, scroll or blur. */
let menuEl = null;
function closeMenu() { if (menuEl) { menuEl.remove(); menuEl = null; } }
function menu(anchor, header, items) {
  closeMenu();
  const m = el("div", { class: "menu", role: "menu" }, header, el("div", { class: "sep" }),
    ...items.filter(Boolean).map(([g, t, f, danger]) => el("button", { class: "mi" + (danger ? " danger" : ""), role: "menuitem", onclick: () => { closeMenu(); f(); } }, ic(g), el("span", {}, t))));
  document.body.append(m);
  const r = anchor.getBoundingClientRect(), mw = m.offsetWidth, mh = m.offsetHeight;
  const x = Math.min(Math.max(8, r.right - mw), innerWidth - mw - 8);
  const y = r.bottom + 4 + mh > innerHeight - 8 ? r.top - mh - 4 : r.bottom + 4;
  m.style.left = x + "px"; m.style.top = Math.max(8, y) + "px";
  menuEl = m;
  m.querySelector(".mi").focus();
}
document.addEventListener("pointerdown", (e) => { if (menuEl && !menuEl.contains(e.target)) closeMenu(); }, true);
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeMenu(); });
document.querySelector("main").addEventListener("scroll", closeMenu);
window.addEventListener("blur", closeMenu);

function activity() {
  const when = (t) => new Date(t * 1000).toLocaleString("ar", { dateStyle: "short", timeStyle: "short" });
  const look = (l) => l === "bad" ? ["bad", "cbad", true] : l === "warn" ? ["warn", "cwarn", true] : l === "ok" ? ["flash", "cacc", true] : ["info", "cdim", false];
  return [el("h1", { class: "top" }, "الحجر والسجل"), el("h2", {}, "الحجر"),
    S.quarantine.length === 0 && el("div", { class: "card" }, empty("box", "الحجر فارغ", "الملفات الخبيثة تُنقل إلى هنا مشفّرة ولا يمكن تشغيلها.")),
    S.quarantine.length > 0 && group(...S.quarantine.map((q) => el("div", { class: "row item" }, ic("box", "ic"), el("div", { class: "grow" }, el("div", { class: "t1" }, base(q.original)), el("div", { class: "sub" }, tr(q.reason))),
      btn("b", "back", "استرجاع", async () => { if (await ask("استرجاع الملف؟", "يعود إلى مجلده ولن يُحجر تلقائياً مرة أخرى، وتشغيله المعزول من حصن يبقى ممنوعاً إن كان خبيثاً.\n\nانتبه: فتحه من Explorer ليس معزولاً.", "استرجاع", true)) call("q_restore", { id: q.id }, "استُرجع الملف"); }),
      icon("del", "حذف نهائي", async () => { if (await ask("حذف نهائي؟", base(q.original) + "\nلا يمكن التراجع.", "حذف", true)) call("q_delete", { id: q.id }, "حُذف نهائياً"); })))),
    el("h2", {}, "السجل"), evs.length === 0 && el("div", { class: "card" }, empty("record", "لا توجد أحداث", "كل ما يفعله التطبيق يظهر هنا.")),
    evs.length > 0 && group(...evs.slice(0, 150).map((e) => { const [g, c, f] = look(e.level); return el("div", { class: "row item" }, ic(g, "ic " + c, f),
      el("div", { class: "grow" }, el("div", { class: "t1" }, e.text), e.path && el("div", { class: "sub path", title: e.path }, base(e.path))), el("span", { class: "sub", style: "white-space:nowrap" }, when(e.time))); }))];
}
function settings() {
  const s = S.settings;
  const save = (c, auto = S.autostart) => call("save_settings", { value: { ...s, ...c }, autostart: auto });
  const tog = (t, k, dis) => sw(t, s[k], (v) => save({ [k]: v }), dis);
  const general = group(row("power", "التشغيل مع Windows", "يبدأ بهدوء بجانب الساعة ليراقب البرامج الجديدة تلقائياً.", sw("التشغيل مع Windows", S.autostart, (v) => save({}, v))),
    row("bell", "الإشعارات", "عند ملف خبيث أو مشبوه.", tog("الإشعارات", "notify")),
    row("theme", "المظهر", null, el("select", { "aria-label": "المظهر", onchange: (e) => save({ theme: e.target.value }) }, ...[["system", "حسب Windows"], ["light", "فاتح"], ["dark", "داكن"]].map(([v, t]) => el("option", { value: v, selected: s.theme === v }, t)))),
    row("bg", "البقاء في الخلفية عند الإغلاق", "للإنهاء: زر يمين على الأيقونة قرب الساعة.", tog("البقاء في الخلفية", "background")));
  const foot = [el("h2", {}, "التحديثات"), S.update && updateCard(),
    group(row("sync", "الإصدار " + S.version, "يبحث في GitHub مرتين يومياً. التحديثات موقّعة، ولا يُثبّت إلا ما وقّعناه.", btn("b", null, "بحث عن تحديث", async () => { const r = await call("update_check"); if (r === false) toast("عندك أحدث إصدار."); })),
      row("power", "التحديث التلقائي", "يثبّت حين تكون النافذة مغلقة، ولا يعمل برنامج معزول أو تطبيق بملء الشاشة.", tog("التحديث التلقائي", "auto_update")))];
  return [el("h1", { class: "top" }, "إعدادات الحماية"),
    group(row("eye", "مراقبة البرامج الجديدة", "يفحص كل برنامج يصل إلى مجلدك الشخصي وأقراصك الأخرى، وفحص شامل كل أسبوع.", tog("المراقبة", "watch")),
      row("box", "حجر الخبيث تلقائياً", "ما يؤكده Defender فقط. المشبوه يُعرض عليك ولا يُوقف.", tog("الحجر التلقائي", "auto_quarantine")),
      row("lock", "قفل البرامج الغريبة", "أي برنامج جديد من الإنترنت بلا توقيع يعمل معزولاً حتى لو فتحته بالضغط المزدوج. تقدر تلغي القفل متى وثقت به.", tog("قفل البرامج الغريبة", "auto_isolate")),
      row("del", "حذف بيانات البرامج المعزولة", "إعداداتها وحفظها داخل العزل.", btn("b", null, "حذف", async () => { if (await ask("حذف بيانات البرامج المعزولة؟", "تُحذف إعداداتها وحفظها داخل العزل نهائياً. ملفاتك تبقى.", "حذف", true)) call("containers_clean", {}, "حُذفت البيانات"); }))),
    el("h2", {}, "عام"), general, foot];
}

const media = matchMedia("(prefers-color-scheme: dark)");
function theme() {
  const t = S ? S.settings.theme : "system";
  document.documentElement.dataset.theme = t === "system" ? (media.matches ? "dark" : "light") : t;
  win.setTheme(t === "system" ? null : t).catch(() => {});
}
media.addEventListener("change", theme);

let setupStarted = false;
function setupPage() {
  const y = S.system, p = y.progress, started = setupStarted || p.running;
  const finish = () => call("save_settings", { value: { ...S.settings, setup: true }, autostart: S.autostart }).then(() => go("protect"));
  if (!started) return [el("div", { class: "hero ok" }, el("div", { class: "disc" }, ic("shield", "", true)), el("div", { class: "grow" }, el("h1", {}, "أهلاً بك في حصن"), el("div", { class: "sub big" }, "نفحص جهازك مرة واحدة، وبعدها يبقى حصن بجانب الساعة يراقب كل برنامج جديد ويعزل ما لا تثق به."))),
    el("div", { class: "card" },
      row("shield", "فحص Defender السريع", "الذاكرة وبرامج بدء التشغيل وأماكن الاختباء المعتادة."),
      row("storage", "فحص كل الأقراص", "نبحث عن برامج فيها علامات خطر، بما فيها الأقراص المخفية في Explorer. لا نحذف شيئاً مشبوهاً، نعرضه عليك فقط.")),
    el("div", { class: "row", style: "margin-top:16px; gap:8px" }, btn("p", "scan", "ابدأ الفحص", () => { setupStarted = true; call("sys_scan"); }), btn("s", null, "لاحقاً", finish)),
    el("div", { class: "sub", style: "margin-top:8px" }, "يأخذ بضع دقائق حسب حجم أقراصك، وتقدر تستخدم جهازك خلاله.")];
  const st = (done, now) => done ? ic("ok", "ic cok", true) : now ? ic("scan", "ic cacc") : ic("file", "ic cdim");
  const s1 = !p.running || p.stage > 1, s2 = !p.running;
  const bad = y.items.filter((i) => i.bad).length, sus = y.items.length - bad;
  return [el("h1", { class: "top" }, s2 ? "انتهى الفحص" : "جاري فحص جهازك…"),
    el("div", { class: "card" },
      el("div", { class: "row" }, st(s1, !s1), el("div", { class: "grow" }, el("div", { class: "t1" }, "فحص Defender السريع"), el("div", { class: "sub" }, s1 ? (y.defender_scan === false ? "تعذّر تشغيله، أكملنا بفحص الملفات" : "تم") : "الذاكرة وبرامج بدء التشغيل…"))),
      el("div", { class: "row" }, st(s2, s1 && !s2), el("div", { class: "grow" }, el("div", { class: "t1" }, "فحص الأقراص"), el("div", { class: "sub" }, s2 ? `${y.files.toLocaleString("ar")} ملف في ${y.drives.join("، ")}` : s1 ? `${p.files.toLocaleString("ar")} ملف…` : "ينتظر"), !s2 && s1 && el("div", { class: "sub path" }, p.at))),
      !s2 && el("div", { class: "prog" })),
    s2 && el("div", { class: "card" },
      row(bad ? "bad" : "ok", bad ? `${bad} ملف خبيث` : "لا ملفات خبيثة", y.moved ? `نقلنا ${y.moved} إلى الحجر` : "Defender لم يجد تهديداً."),
      row(sus ? "warn" : "ok", sus ? `${sus} ملف مشبوه` : "لا ملفات مشبوهة", sus ? "لم نوقفها. راجعها في صفحة الحماية وشغّل ما تحتاجه معزولاً." : null)),
    s2 && el("div", { class: "row", style: "margin-top:16px" }, btn("p", null, "ادخل إلى حصن", finish))];
}

let seq = 0;
async function refresh(full) {
  const n = ++seq;
  try {
    const s = await invoke("snapshot");
    const loads = [];
    if (page === "act") loads.push(invoke("events").then((x) => (evs = x)));
    if (page === "apps") loads.push(invoke("programs").then((x) => (progs = x)), invoke("zones").then((x) => (zones = x)));
    await Promise.all(loads);
    if (n !== seq) return;
    const old = S && S.settings.theme;
    S = s;
    if (old !== S.settings.theme) theme();
  } catch (e) {
    if (n === seq) $("page").replaceChildren(el("div", { class: "card row" }, ic("bad", "ic cbad", true), el("div", { class: "grow" }, "تعذّر قراءة البيانات: " + e)));
    return;
  }
  nav();
  $("page").replaceChildren(...(S.settings.setup ? pages[page][2]() : setupPage()).flat().filter(Boolean));
}

const cap = (g, t, f, c = "") => el("button", { class: "cap " + c, title: t, "aria-label": t, tabIndex: -1, onclick: f }, ic(g));
$("caps").append(cap("close", "إغلاق", () => win.close(), "x"), cap("max", "تكبير", () => win.toggleMaximize()), cap("min", "تصغير", () => win.minimize()));
window.addEventListener("blur", () => document.body.classList.add("inactive"));
window.addEventListener("focus", () => { document.body.classList.remove("inactive"); refresh(false); checkDefender(); });
theme();
let pending = null;
window.__TAURI__.event.listen("changed", () => { if (!pending) pending = setTimeout(() => { pending = null; refresh(false); }, 400); });
go("protect");
checkDefender();
